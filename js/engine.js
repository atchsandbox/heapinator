/*
 * Splunk Heap Analyzer — core engine (no DOM, no network).
 *
 * Parses jemalloc heap profiles produced for splunkd, builds growth models,
 * finds monotonic (leaking) allocation stacks and produces a flamegraph model.
 *
 * Works both in the browser (window.SHAEngine) and in Node (module.exports),
 * so it can be unit-tested against real captures.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SHAEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const FILE_RE = /heap_data\.(\d+)\.(\d+)\.i(\d+)\.heap$/;
  const SUMMARY_RE = /^\s*t\*:\s*(\d+):\s*(\d+)\s*\[(\d+):\s*(\d+)\]/;

  function basename(p) {
    const i = p.lastIndexOf('/');
    return i >= 0 ? p.slice(i + 1) : p;
  }

  function abortError() { const e = new Error('Aborted'); e.name = 'AbortError'; return e; }
  function checkAbort(signal) { if (signal && signal.aborted) throw abortError(); }

  function isGzip(buf) {
    return buf && buf[0] === 0x1f && buf[1] === 0x8b;
  }
  function isXz(buf) {
    return buf && buf[0] === 0xfd && buf[1] === 0x37 && buf[2] === 0x7a &&
      buf[3] === 0x58 && buf[4] === 0x5a;
  }

  // ------------------------------------------------------------------ tar ---
  // GNU tar (@LongLink, type 'L') and PAX ('x'/'g', "path=") long-name handling.
  function tarCleanName(n) {
    return (n || '').replace(/\0.*$/, '').replace(/^\.\//, '').trim();
  }
  function paxPath(txt) {
    const m = /(?:^|\n)\d+ path=(.*)(?:\n|$)/.exec(txt) || /(?:^|\n)path=(.*)(?:\n|$)/.exec(txt);
    return m ? m[1] : null;
  }

  // Parse a tar buffer into [{name, data:Uint8Array}]. 512-byte headers.
  function parseTar(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const out = [];
    let off = 0;
    let pendingName = null;
    const td = new TextDecoder();
    while (off + 512 <= bytes.length) {
      const header = bytes.subarray(off, off + 512);
      // end-of-archive: zero block
      let allZero = true;
      for (let i = 0; i < 512; i++) if (header[i] !== 0) { allZero = false; break; }
      if (allZero) break;
      const name = td.decode(header.subarray(0, 100)).replace(/\0.*$/, '');
      const sizeOct = td.decode(header.subarray(124, 136)).replace(/\0.*$/, '').trim();
      const size = parseInt(sizeOct, 8) || 0;
      const type = header[156];
      const prefix = td.decode(header.subarray(345, 500)).replace(/\0.*$/, '');
      off += 512;
      const data = bytes.subarray(off, off + size);

      if (type === 0x4c) {                 // 'L' GNU long name
        pendingName = td.decode(data).replace(/\0.*$/, '');
      } else if (type === 0x78 || type === 0x67) {  // 'x'/'g' PAX extended header
        const p = paxPath(td.decode(data));
        if (p) pendingName = p;
      } else if (type === 0 || type === 48) {       // regular file
        const full = tarCleanName(pendingName || (prefix ? prefix + '/' + name : name));
        pendingName = null;
        if (/\.heap$/i.test(full)) out.push({ name: full, data });
      } else {
        pendingName = null;              // dirs/links/etc.
      }
      off += Math.ceil(size / 512) * 512;
    }
    return out;
  }

  // ------------------------------------------------------------- gzip/xz ---
  // Streaming tar index over a File/Blob-like object (uses .size and .slice),
  // so an uncompressed .tar never needs to be loaded into memory.
  async function indexTar(file, onProgress) {
    const entries = [];
    const size = file.size;
    const td = new TextDecoder();
    let off = 0, guard = 0, pendingName = null;
    while (off + 512 <= size && guard++ < 5e6) {
      const buf = new Uint8Array(await file.slice(off, off + 512).arrayBuffer());
      let zero = true;
      for (let i = 0; i < 512; i++) if (buf[i] !== 0) { zero = false; break; }
      if (zero) break;
      const name = td.decode(buf.subarray(0, 100)).replace(/\0.*$/, '');
      const prefix = td.decode(buf.subarray(345, 500)).replace(/\0.*$/, '');
      const sizeOct = td.decode(buf.subarray(124, 136)).replace(/\0.*$/, '').trim();
      const sz = parseInt(sizeOct, 8) || 0;
      const type = buf[156];
      const dataStart = off + 512;

      if (type === 0x4c || type === 0x78 || type === 0x67) {
        const d = new Uint8Array(await file.slice(dataStart, dataStart + sz).arrayBuffer());
        const txt = td.decode(d);
        if (type === 0x4c) pendingName = txt.replace(/\0.*$/, '');
        else { const p = paxPath(txt); if (p) pendingName = p; }
      } else if (type === 0 || type === 48) {
        const full = tarCleanName(pendingName || (prefix ? prefix + '/' + name : name));
        pendingName = null;
        if (/\.heap$/i.test(full)) entries.push({ name: full, file, start: dataStart, size: sz });
      } else {
        pendingName = null;
      }

      off = dataStart + Math.ceil(sz / 512) * 512;
      if (onProgress && entries.length && entries.length % 50 === 0) onProgress(entries.length + ' heap files indexed');
    }
    return entries;
  }
  async function gunzip(bytes) {
    if (typeof DecompressionStream === 'function' && typeof Response === 'function') {
      const ds = new DecompressionStream('gzip');
      const stream = new Blob([bytes]).stream().pipeThrough(ds);
      return new Uint8Array(await new Response(stream).arrayBuffer());
    }
    // Node fallback
    if (typeof require === 'function') {
      const zlib = require('zlib');
      return new Uint8Array(zlib.gunzipSync(Buffer.from(bytes)));
    }
    throw new Error('gzip decompression not available in this environment');
  }

  // --------------------------------------------------------- heap parsing ---
  function parseSummary(text) {
    // text may be a head slice; first line is heap_v2/<interval>, second t*:
    const lines = text.split('\n');
    let interval = 0;
    for (let i = 0; i < Math.min(lines.length, 6); i++) {
      const m = /^heap_v2\/(\d+)/.exec(lines[i]);
      if (m) { interval = parseInt(m[1], 10); }
      const s = SUMMARY_RE.exec(lines[i]);
      if (s) {
        return {
          interval,
          samples: parseInt(s[1], 10),
          inuse: parseInt(s[2], 10),
          cumSamples: parseInt(s[3], 10),
          cum: parseInt(s[4], 10),
        };
      }
    }
    return null;
  }

  function parseMapLine(line, out) {
    // start-end perms offset dev inode path
    const sp1 = line.indexOf(' ');
    if (sp1 < 0) return;
    const dash = line.indexOf('-');
    if (dash < 0) return;
    const startS = line.slice(0, dash);
    const endS = line.slice(dash + 1, sp1);
    if (!/^[0-9a-f]+$/.test(startS) || !/^[0-9a-f]+$/.test(endS)) return;
    const rest = line.slice(sp1 + 1);
    const parts = rest.split(/\s+/);
    // parts: [perms, offset, dev, inode, path...]
    if (parts.length < 5) return;
    const off = parseInt(parts[1], 16);
    const path = parts.slice(4).join(' ');
    if (!path) return;
    out.push({
      start: parseInt(startS, 16),
      end: parseInt(endS, 16),
      off: off || 0,
      path: path,
    });
  }

  // Full parse: returns { interval, summary, records, map }
  function parseHeapProfile(text) {
    const lines = text.split('\n');
    const records = [];
    const map = [];
    let interval = 0;
    let summary = null;
    let inMap = false;
    let cur = null; // current record awaiting its t* line

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (inMap) { parseMapLine(line, map); continue; }
      if (line.startsWith('MAPPED_LIBRARIES:')) { inMap = true; continue; }
      if (line.length === 0) continue;
      if (line.charCodeAt(0) === 64 /* @ */) {
        cur = { stack: line.slice(2).trim().split(' '), inuse: 0, cum: 0, samples: 0 };
        records.push(cur);
        continue;
      }
      // count lines: "  t*: a: b [c: d]" / "  tN: ..."
      const t = line.trimStart();
      if (t.charCodeAt(0) !== 116 /* t */) continue;
      const c1 = t.charCodeAt(1);
      const isStar = c1 === 42; // *
      const isDigit = c1 >= 48 && c1 <= 57;
      if (!isStar && !isDigit) continue;
      const m = SUMMARY_RE.exec(t);
      if (!m) continue;
      if (!cur) {
        // summary block (first t* before any @)
        if (isStar && !summary) {
          const hm = /^heap_v2\/(\d+)/.exec(lines[0] || '');
          interval = hm ? parseInt(hm[1], 10) : interval;
          summary = {
            interval,
            samples: parseInt(m[1], 10),
            inuse: parseInt(m[2], 10),
            cumSamples: parseInt(m[3], 10),
            cum: parseInt(m[4], 10),
          };
        }
      } else if (isStar) {
        cur.inuse = parseInt(m[2], 10);
        cur.samples = parseInt(m[1], 10);
        cur.cum = parseInt(m[4], 10);
      }
    }
    return { interval, summary, records, map };
  }

  // ------------------------------------------------------------ addresses ---
  function findRange(map, addr) {
    // map sorted by start; binary search
    let lo = 0, hi = map.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (map[mid].start <= addr && addr < map[mid].end) return map[mid];
      if (map[mid].start > addr) hi = mid - 1; else lo = mid + 1;
    }
    return null;
  }

  function addrInt(a) {
    return typeof a === 'number' ? a : parseInt(a, 16);
  }

  // vaddr = addr - (range.start - range.off)  =>  addr - start + off
  function frameFor(addr, map, symbols) {
    const a = addrInt(addr);
    const r = findRange(map, a);
    if (!r) return { addr: a, mod: '?', vaddr: a, fn: null };
    const vaddr = a - r.start + r.off;
    const mod = basename(r.path);
    let fn = null;
    if (symbols && /(^|\/)splunkd$/.test(r.path)) {
      fn = lookupSymbol(symbols, vaddr);
    }
    return { addr: a, mod, vaddr, fn };
  }

  // ------------------------------------------------------------- symbols ----
  // bundle: { build, sym: "hex\tname\nhex\tname\n..." } (sorted by value)
  function buildSymbolTable(bundle) {
    if (!bundle) return null;
    const vals = [];
    const names = [];
    const s = bundle.sym || '';
    let i = 0;
    const n = s.length;
    while (i < n) {
      let j = s.indexOf('\t', i);
      if (j < 0) break;
      const v = parseInt(s.slice(i, j), 16);
      let k = s.indexOf('\n', j + 1);
      if (k < 0) k = n;
      vals.push(v);
      names.push(s.slice(j + 1, k));
      i = k + 1;
    }
    return { build: bundle.build, vals, names };
  }

  function lookupSymbolAt(tab, vaddr) {
    if (!tab || !tab.vals.length) return null;
    let lo = 0, hi = tab.vals.length - 1, ans = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (tab.vals[mid] <= vaddr) { ans = mid; lo = mid + 1; } else hi = mid - 1;
    }
    if (ans < 0) return null;
    return { name: tab.names[ans], off: vaddr - tab.vals[ans] };
  }

  function lookupSymbol(tab, vaddr) {
    const r = lookupSymbolAt(tab, vaddr);
    if (!r) return null;
    return r.off ? r.name + ' +0x' + r.off.toString(16) : r.name;
  }

  function concatBytes(chunks) {
    let n = 0;
    for (const c of chunks) n += c.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return out;
  }

  // Sequential tar scan over a (decompressed) ReadableStream. Handles GNU @LongLink
  // and PAX headers. For each regular heap file it calls onEntry(name,size) which may
  // return a sink {write(chunk), end()} to receive that file's bytes, or null to skip.
  async function scanTarStream(stream, onEntry, match, signal) {
    const td = new TextDecoder();
    const reader = stream.getReader();
    const isMatch = match
      ? (name => (match instanceof RegExp ? match.test(name) : match(name)))
      : (name => /\.heap$/i.test(name));
    let buf = new Uint8Array(0);
    async function fill(n) {
      while (buf.length < n) {
        checkAbort(signal);
        const { value, done } = await reader.read();
        if (done) return false;
        const merged = new Uint8Array(buf.length + value.length);
        merged.set(buf); merged.set(value, buf.length);
        buf = merged;
      }
      return true;
    }
    function consume(n) { const out = buf.subarray(0, n); buf = buf.subarray(n); return out; }
    let pendingName = null;
    try {
      while (true) {
        checkAbort(signal);
        if (!await fill(512)) break;
        const h = consume(512);
        let zero = true;
        for (let i = 0; i < 512; i++) if (h[i] !== 0) { zero = false; break; }
        if (zero) break;
        const name = td.decode(h.subarray(0, 100)).replace(/\0.*$/, '');
        const prefix = td.decode(h.subarray(345, 500)).replace(/\0.*$/, '');
        const size = parseInt(td.decode(h.subarray(124, 136)).replace(/\0.*$/, '').trim(), 8) || 0;
        const type = h[156];
        const padded = Math.ceil(size / 512) * 512;

        if (type === 0x4c || type === 0x78 || type === 0x67) {   // long name / pax
          if (!await fill(size)) break;
          const txt = td.decode(consume(size));
          if (type === 0x4c) pendingName = txt.replace(/\0.*$/, '');
          else { const p = paxPath(txt); if (p) pendingName = p; }
          const pad = padded - size;
          if (pad) { if (!await fill(pad)) break; consume(pad); }
        } else if (type === 0 || type === 48) {                  // regular file
          const full = tarCleanName(pendingName || (prefix ? prefix + '/' + name : name));
          pendingName = null;
          const sink = isMatch(full) ? await onEntry(full, size) : null;
          let remaining = size;
          while (remaining > 0) {
            checkAbort(signal);
            const chunk = Math.min(remaining, 1 << 20);
            if (!await fill(chunk)) { remaining = 0; break; }
            const d = consume(chunk);
            if (sink && sink.write) sink.write(d);
            remaining -= chunk;
          }
          if (sink && sink.end) sink.end();
          const pad = padded - size;
          if (pad) { if (!await fill(pad)) break; consume(pad); }
        } else {                                                 // dirs/links/etc.
          pendingName = null;
          if (padded) { if (!await fill(padded)) break; consume(padded); }
        }
      }
    } finally {
      try { reader.releaseLock(); } catch (e) { /* ignore */ }
    }
  }

  // ------------------------------------------------------------- analysis ---
  function groupByPid(files) {
    const byPid = new Map();
    for (const f of files) {
      const m = FILE_RE.exec(f.name);
      if (!m) continue;
      const pid = +m[1], seq = +m[2];
      if (!byPid.has(pid)) byPid.set(pid, []);
      byPid.get(pid).push({ name: f.name, seq });
    }
    for (const arr of byPid.values()) arr.sort((a, b) => a.seq - b.seq);
    return byPid;
  }

  function monotonic(series, tol) {
    tol = tol == null ? 0.98 : tol;
    for (let i = 1; i < series.length; i++) {
      if (series[i] < series[i - 1] * tol) return false;
    }
    return true;
  }

  /**
   * opts:
   *   files:      [{name, size}]
   *   readText:   async (name) => string
   *   readHead:   async (name, n) => string
   *   symbols:    symbol table (or null)
   *   pid:        force pid (optional)
   *   stride:     sampling stride for pass 2 (optional)
   *   topN:       number of stacks to track
   *   onProgress: ({phase, done, total, note}) => void
   */
  async function analyze(opts) {
    const onProgress = opts.onProgress || function () {};
    const byPid = groupByPid(opts.files);
    if (!byPid.size) throw new Error('No heap_data.<pid>.<seq>.i<n>.heap files found.');
    let pid = opts.pid;
    if (pid == null) {
      pid = [...byPid.entries()].sort((a, b) => b[1].length - a[1].length)[0][0];
    }
    const list = byPid.get(pid);
    if (!list) throw new Error('pid ' + pid + ' not present');

    // pass 1: summaries
    const signal = opts.signal;
    const growth = [];
    for (let i = 0; i < list.length; i++) {
      checkAbort(signal);
      const head = await opts.readHead(list[i].name, 2048);
      const s = parseSummary(head);
      if (s) growth.push({ seq: list[i].seq, name: list[i].name, ...s });
      if (i % 25 === 0) onProgress({ phase: 'scan', done: i, total: list.length });
    }
    onProgress({ phase: 'scan', done: list.length, total: list.length });

    let peakIdx = 0;
    for (let i = 1; i < growth.length; i++) if (growth[i].inuse > growth[peakIdx].inuse) peakIdx = i;

    // choose snapshots for pass 2
    const maxSamples = opts.maxSamples || 60;
    const stride = opts.stride || Math.max(1, Math.floor(list.length / maxSamples));
    const sel = new Set([0, peakIdx, growth.length - 1]);
    for (let i = 0; i < growth.length; i += stride) sel.add(i);
    const selIdx = [...sel].filter(x => x >= 0 && x < growth.length).sort((a, b) => a - b);

    // let streamed sources prefetch the exact files we're about to read
    checkAbort(signal);
    if (opts.prepare) await opts.prepare(selIdx.map(gi => growth[gi].name));

    const perSnap = [];
    let refMap = null;
    for (let k = 0; k < selIdx.length; k++) {
      checkAbort(signal);
      const gi = selIdx[k];
      const text = await opts.readText(growth[gi].name);
      const prof = parseHeapProfile(text);
      if (!refMap && prof.map.length) refMap = prof.map;
      const m = new Map();
      let total = 0;
      for (const r of prof.records) {
        const key = r.stack.join(' ');
        m.set(key, (m.get(key) || 0) + r.inuse);
        total += r.inuse;
      }
      perSnap.push({ seq: growth[gi].seq, gi, total, stacks: m, records: prof.records });
      onProgress({ phase: 'parse', done: k + 1, total: selIdx.length });
    }

    const ref = perSnap.find(p => p.gi === peakIdx) || perSnap[perSnap.length - 1];
    const topN = opts.topN || 25;

    const topKeys = [...ref.stacks.entries()].sort((a, b) => b[1] - a[1]).slice(0, topN);

    const stacks = topKeys.map(([key, peak]) => {
      const series = perSnap.map(p => ({ seq: p.seq, inuse: p.stacks.get(key) || 0 }));
      const vals = series.map(s => s.inuse);
      const addrs = key.length ? key.split(' ') : [];
      const frames = addrs.map(a => frameFor(a, refMap, opts.symbols));

      // Leak detection: evaluate monotonicity over the accumulation phase only
      // (up to the peak), so a restart/reset at the end does not mask a leak.
      let peakAt = 0;
      for (let i = 1; i < vals.length; i++) if (vals[i] > vals[peakAt]) peakAt = i;
      const peakVal = vals.length ? vals[peakAt] : 0;
      const acc = vals.slice(0, peakAt + 1);
      const monoUp = acc.length > 1 ? monotonic(acc) : acc.length === 1;
      const first = vals.length ? vals[0] : 0;
      const last = vals.length ? vals[vals.length - 1] : 0;
      // Growth must be real accumulation, not a stack that jumps then stays flat:
      // measure from the first non-zero sample.
      let nz = 0;
      while (nz < acc.length && acc[nz] === 0) nz++;
      const base = nz < acc.length ? acc[nz] : 0;
      const growthAbs = peakVal - base;
      const grew = peakVal > 50e6 && growthAbs > 50e6 &&
        (base === 0 ? true : peakVal > base * 1.5);
      const leak = monoUp && grew;
      const resetAfterPeak = peakAt < vals.length - 1 && last < peakVal * 0.2;

      return {
        addrs,
        frames,
        inusePeak: peakVal,
        inuseFirst: first,
        inuseLast: last,
        monotonic: monoUp,
        leak,
        resetAfterPeak,
        peakAtSeq: series.length ? series[peakAt].seq : null,
        series,
      };
    });

    // flamegraph model: every stack in the reference snapshot, symbolized
    const flame = [];
    for (const r of ref.records) {
      const frames = r.stack.map(a => frameFor(a, refMap, opts.symbols));
      flame.push({ frames, value: r.inuse });
    }

    let exe = null, exeBase = null;
    if (refMap) {
      for (const r of refMap) {
        if (/\/splunkd$/.test(r.path) && r.off === 0) { exe = r.path; exeBase = r.start; break; }
      }
    }

    return {
      manifest: {
        pid,
        snapshots: list.length,
        sampled: selIdx.length,
        refSeq: ref.seq,
        interval: growth[0] ? growth[0].interval : 0,
        exe, exeBase,
        symbolBuild: opts.symbols ? opts.symbols.build : null,
      },
      growth,
      stacks,
      flame,
      totals: {
        first: growth.length ? growth[0].inuse : 0,
        peak: growth.length ? growth[peakIdx].inuse : 0,
        last: growth.length ? growth[growth.length - 1].inuse : 0,
        peakSeq: growth.length ? growth[peakIdx].seq : 0,
        snapshotsAll: byPid.size,
      },
      pids: [...byPid.entries()]
        .map(([p, l]) => ({ pid: p, snapshots: l.length }))
        .sort((a, b) => b.snapshots - a.snapshots),
    };
  }

  return {
    FILE_RE,
    parseTar,
    indexTar,
    scanTarStream,
    concatBytes,
    gunzip,
    isGzip,
    isXz,
    parseSummary,
    parseHeapProfile,
    parseMapLine,
    findRange,
    frameFor,
    buildSymbolTable,
    lookupSymbol,
    lookupSymbolAt,
    groupByPid,
    monotonic,
    analyze,
    addrInt,
    basename,
  };
});
