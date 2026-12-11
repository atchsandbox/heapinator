/* Splunk Heap Analyzer — UI wiring. Uses SHAEngine, SHACharts, SHAFlame. */
(function () {
  'use strict';
  const E = window.SHAEngine;
  const C = window.SHACharts;
  const F = window.SHAFlame;

  const $ = sel => document.querySelector(sel);
  const versions = window.SHA_VERSIONS || [];
  const loadedScripts = {};
  const symbolCache = {};
  let lastModel = null;
  let lastSource = null;
  let currentToken = null;
  let activeInput = 'files';

  const fmt = C.humanBytes;

  // ---------------------------------------------------------------- versions
  function fillVersionSelect(sel) {
    if (!sel) return;
    sel.innerHTML = '';
    for (const v of versions) {
      const o = document.createElement('option');
      o.value = v.version;
      o.textContent = `${v.version}  (build ${v.build}, ${v.count.toLocaleString()} fns)`;
      sel.appendChild(o);
    }
    const pref = versions.find(v => v.version.startsWith('10.4')) || versions[versions.length - 1];
    if (pref) sel.value = pref.version;
  }

  function initVersions() {
    if (!versions.length) {
      ['#version', '#pstackVersion'].forEach(s => {
        const el = $(s); if (el) el.innerHTML = '<option value="">(no symbol data available)</option>';
      });
      $('#bakeHint').style.display = 'block';
      return;
    }
    fillVersionSelect($('#version'));
    fillVersionSelect($('#pstackVersion'));
  }

  // pick a baked version found in a filename/folder (e.g. "...stacks-...-10.0.2.tar.xz")
  function detectVersion(text) {
    const hits = versions.filter(v =>
      new RegExp(v.version.replace(/\./g, '\\.') + '(?![0-9])').test(text));
    hits.sort((a, b) => b.version.length - a.version.length);
    return hits.length ? hits[0].version : null;
  }

  function loadScript(src) {
    return new Promise((res, rej) => {
      if (loadedScripts[src]) return res();
      const s = document.createElement('script');
      s.src = src;
      s.onload = () => { loadedScripts[src] = true; res(); };
      s.onerror = () => rej(new Error('failed to load ' + src));
      document.head.appendChild(s);
    });
  }

  async function getSymbols(version) {
    if (!version) return null;
    if (symbolCache[version]) return symbolCache[version];
    const v = versions.find(x => x.version === version);
    if (!v) throw new Error('symbol data is not available for version: ' + version);
    setStatus('Loading symbol bundle ' + version + ' …', true);
    await loadScript(v.file);
    const bundle = window.SHA_SYMBOLS && window.SHA_SYMBOLS[version];
    if (!bundle) throw new Error('symbol bundle empty: ' + version);
    symbolCache[version] = E.buildSymbolTable(bundle);
    return symbolCache[version];
  }

  // ------------------------------------------------------------------ input
  async function fileToText(file, start, end) {
    return (await file.slice(start, end).text()).replace(/\0+$/, '');
  }

  function entrySource(entries) {
    return {
      files: entries.map(e => ({ name: e.name, size: e.size })),
      readHead: (name, n) => {
        const e = entries.find(x => x.name === name);
        return e.file.slice(e.start || 0, (e.start || 0) + Math.min(n, e.size)).text();
      },
      readText: (name) => {
        const e = entries.find(x => x.name === name);
        if (e.data) return Promise.resolve(new TextDecoder().decode(e.data));
        return e.file.slice(e.start || 0, (e.start || 0) + e.size).text();
      },
    };
  }

  const indexTar = (file, onProgress) => E.indexTar(file, onProgress);

  async function magicOf(file) {
    return new Uint8Array(await file.slice(0, 6).arrayBuffer());
  }

  // Streaming two-pass source for compressed archives (xz / gzip).
  // Pass 1: scan all entries, keep only each snapshot's summary line (~2 KB).
  // Pass 2: re-scan and keep only the full text of the snapshots we will analyse.
  async function streamedSource(file, kind, onProgress) {
    const X = window['xz-decompress'];
    const makeStream = () => {
      const s = file.stream();
      if (kind === 'gzip') return s.pipeThrough(new DecompressionStream('gzip'));
      if (!X || !X.XzReadableStream) throw new Error('XZ decoder failed to load (site/js/vendor/xz-decompress.min.js)');
      return new X.XzReadableStream(s);
    };
    const td = new TextDecoder();

    setStatus('Pass 1 of 2: scanning ' + file.name + ' (' + kind + ') …', true);
    const order = [];
    await E.scanTarStream(makeStream(), (name, size) => {
      const item = { name, size, parts: [], len: 0 };
      order.push(item);
      return {
        write: c => {
          if (item.len < 2048) {
            const t = c.subarray(0, Math.min(c.length, 2048 - item.len));
            item.parts.push(t); item.len += t.length;
          }
        },
        end: () => {},
      };
    }, null, currentToken);
    if (!order.length) throw new Error('Decompressed ' + file.name + ' found no heap files. Is it a tar archive?');
    const heads = new Map(order.map(it => [it.name, td.decode(E.concatBytes(it.parts))]));

    const cache = new Map();
    const prepare = async (names) => {
      setStatus('Pass 2 of 2: reading ' + names.length + ' snapshot(s) …', true);
      const need = new Set(names);
      const partsMap = new Map();
      await E.scanTarStream(makeStream(), (name) => {
        if (!need.has(name)) return null;
        const parts = []; partsMap.set(name, parts);
        return { write: c => parts.push(c), end: () => {} };
      }, null, currentToken);
      for (const n of need) {
        const p = partsMap.get(n);
        if (p) cache.set(n, td.decode(E.concatBytes(p)));
      }
    };

    return {
      files: order.map(it => ({ name: it.name, size: it.size })),
      readHead: name => Promise.resolve(heads.get(name) || ''),
      readText: name => Promise.resolve(cache.get(name) || ''),
      prepare,
      streamed: true,
    };
  }

  async function buildSource(fileList, onProgress) {
    const files = [...fileList];
    const tars = files.filter(f => /\.(tar|tar\.gz|tgz|tar\.xz)$/i.test(f.name));
    const heaps = files.filter(f => /\.heap$/i.test(f.name));
    if (tars.length === 1 && heaps.length === 0) {
      const t = tars[0];
      const m = await magicOf(t);
      const hex = [...m.slice(0, 4)].map(x => x.toString(16).padStart(2, '0')).join(' ');
      if (E.isXz(m)) return streamedSource(t, 'xz', onProgress);
      if (E.isGzip(m)) return streamedSource(t, 'gzip', onProgress);
      // otherwise assume an uncompressed tar
      const entries = await indexTar(t, onProgress);
      if (!entries.length) {
        throw new Error('No .heap files found in ' + t.name +
          '. It was not recognised as a tar (first bytes: ' + hex + '). ' +
          'If it is compressed, expected XZ magic "fd 37 7a 58 5a" or GZIP "1f 8b".');
      }
      return entrySource(entries);
    }
    if (!heaps.length) throw new Error('No .heap files found. Upload a heap .tar / .tar.gz / .tar.xz, or the extracted folder.');
    const entries = heaps.map(f => ({
      name: f.webkitRelativePath || f.name,
      file: f,
      start: 0,
      size: f.size,
    }));
    return entrySource(entries);
  }

  // -------------------------------------------------------------- rendering
  function setStatus(msg, spinner) {
    const s = $('#status');
    s.textContent = msg || '';
    s.className = spinner ? 'status loading' : 'status';
  }

  function card(label, value, sub) {
    return `<div class="card"><div class="card-label">${label}</div>
      <div class="card-value">${value}</div>${sub ? `<div class="card-sub">${sub}</div>` : ''}</div>`;
  }

  const ALLOC_FRAME = /^(operator new|operator delete|malloc|calloc|realloc|free|je_malloc|je_free|je_calloc|je_realloc|_Znwm|_Znam|_ZdlPv|_ZdaPv|__libc_malloc|__libc_free|__libc_calloc|__libc_realloc)\b|jemalloc/i;

  // "StreamGroup::StreamGroup(Pathname const&, ...) +0x12b" -> "StreamGroup::StreamGroup +0x12b"
  function stripArgs(name) {
    let off = '';
    const m = / \+0x[0-9a-f]+$/.exec(name);
    if (m) { off = m[0]; name = name.slice(0, name.length - off.length); }
    if (name.endsWith(')')) {
      let d = 0;
      for (let i = name.length - 1; i >= 0; i--) {
        const c = name[i];
        if (c === ')') d++;
        else if (c === '(') { d--; if (d === 0) { name = name.slice(0, i).replace(/\s+$/, ''); break; } }
      }
    }
    return name + off;
  }

  function frameLabel(f) {
    return stripArgs(f.fn || `${f.mod}+0x${(f.vaddr >>> 0).toString(16)}`);
  }

  // first frame that isn't the generic allocator = the real allocation site
  function meaningfulFrame(frames) {
    for (const f of frames) if (f.fn && !ALLOC_FRAME.test(f.fn)) return f;
    return frames.find(f => f.fn) || frames[0];
  }
  function stackLabel(s) {
    const f = meaningfulFrame(s.frames);
    return f ? frameLabel(f) : 'stack';
  }
  function shorten(name, n) {
    n = n || 110;
    return name.length > n ? name.slice(0, n - 1) + '…' : name;
  }

  function renderResults(model) {
    lastModel = model;
    const m = model.manifest;
    const leakCount = model.stacks.filter(s => s.leak).length;
    $('#summary').innerHTML = [
      card('Splunk version (symbols)', $('#version').value || 'none'),
      card('Indexer pid', m.pid, `${m.snapshots.toLocaleString()} snapshots (${m.sampled} sampled)`),
      card('Live heap (first → peak)', `${fmt(model.totals.first)} → ${fmt(model.totals.peak)}`, `peak at snapshot #${m.refSeq}`),
      card('Leak candidates', String(leakCount), leakCount ? 'continuously growing, never released' : 'none detected'),
    ].join('');
    $('#results').style.display = 'block';

    // growth chart
    C.growthChart($('#chart'), model);

    // leak stacks
    const leaks = model.stacks.filter(s => s.leak).sort((a, b) => b.inusePeak - a.inusePeak);
    const leakHtml = leaks.length ? leaks.map(s => {
      const name = stackLabel(s);
      return `<details class="stack leak" open>
        <summary>
          <span class="badge warn">LEAK</span>
          <span class="stack-name">${escapeHtml(name)}</span>
          <span class="stack-meta">peak ${fmt(s.inusePeak)} · grew ${fmt(s.inusePeak - s.inuseFirst)}${s.resetAfterPeak ? ' · reset on restart' : ''}</span>
        </summary>
        <ol class="frames">${s.frames.map(f => `<li>${escapeHtml(frameLabel(f))}</li>`).join('')}</ol>
      </details>`;
    }).join('') : '<p class="muted">No continuously growing (leaking) stacks were detected in this capture.</p>';
    $('#leaks').innerHTML = leakHtml;

    // top stacks
    const rows = model.stacks.slice(0, 20).map(s => {
      const name = stackLabel(s);
      return `<tr>
        <td>${s.leak ? '<span class="badge warn">LEAK</span>' : ''}</td>
        <td class="num">${fmt(s.inusePeak)}</td>
        <td class="num">${fmt(s.inuseFirst)}</td>
        <td class="num">${fmt(Math.max(0, s.inusePeak - s.inuseFirst))}</td>
        <td class="mono" title="${escapeHtml(name)}">${escapeHtml(shorten(name, 110))}</td>
        <td><details><summary>frames</summary><ol class="frames">${s.frames.map(f => `<li>${escapeHtml(frameLabel(f))}</li>`).join('')}</ol></details></td>
      </tr>`;
    }).join('');
    $('#stackTable tbody').innerHTML = rows;

    // flamegraph
    const flameStacks = model.flame.map(fs => ({ frames: fs.frames.map(frameLabel), value: fs.value }));
    F.render($('#flame'), flameStacks, {
      title: `heap-analysis — pid ${model.manifest.pid}`,
      onFrame: f => {
        $('#frameDetail').innerHTML = `<strong>${escapeHtml(f.name)}</strong><br>${fmt(f.value)} (${(100 * f.value / model.totals.peak).toFixed(2)}% of peak live heap)`;
      },
    });
  }

  // ----------------------------------------------------------------- pstack
  async function looksArchive(f) {
    if (/\.(tar|tar\.gz|tgz|tar\.xz)$/i.test(f.name)) return true;
    const b = new Uint8Array(await f.slice(0, 512).arrayBuffer());
    if (b[0] === 0x1f && b[1] === 0x8b) return true;                       // gzip
    if (b[0] === 0xfd && b[1] === 0x37 && b[2] === 0x7a && b[3] === 0x58) return true; // xz
    if (b.length >= 262 && b[257] === 0x75 && b[258] === 0x73 && b[259] === 0x74) return true; // ustar
    return false;
  }

  const STACK_TEXT_RE = /\.(out|txt|log|stack|stacks|folded|dump)$/i;
  function interestingEntry(name) { return STACK_TEXT_RE.test(name) || /stack|pstack/i.test(name); }

  // Extract text entries from a tar / tar.gz / tar.xz and hand each to onEntry.
  async function scanArchiveText(file, onEntry) {
    const m = new Uint8Array(await file.slice(0, 6).arrayBuffer());
    if (E.isXz(m) || E.isGzip(m)) {
      const X = window['xz-decompress'];
      const makeStream = () => {
        const s = file.stream();
        if (E.isGzip(m)) return s.pipeThrough(new DecompressionStream('gzip'));
        if (!X || !X.XzReadableStream) throw new Error('XZ decoder failed to load');
        return new X.XzReadableStream(s);
      };
      await E.scanTarStream(makeStream(), (name, size) => {
        if (!size) return null;
        const parts = [];
        return { write: c => parts.push(c), end: () => onEntry(name, new TextDecoder().decode(E.concatBytes(parts))) };
      }, name => interestingEntry(name), currentToken);
    } else {
      const entries = await E.indexTar(file);
      for (const e of entries) {
        if (!e.size || !interestingEntry(e.name)) continue;
        const ab = await e.file.slice(e.start, e.start + e.size).arrayBuffer();
        onEntry(e.name, new TextDecoder().decode(new Uint8Array(ab)));
      }
    }
  }

  async function runPstack() {
    const P = window.SHAPstack;
    const files = [...$('#pstackFiles').files, ...($('#pstackFolder').files || [])];
    const pasted = $('#pstackText').value.trim();
    if (!files.length && !pasted) { $('#pstackStatus').textContent = 'Paste stack text, or choose files/an archive first.'; return; }
    const token = { aborted: false };
    currentToken = token;

    // symbolise splunkd frames with the selected version if available
    let symbolize = null;
    const version = $('#pstackVersion').value;
    try {
      const tab = version ? await getSymbols(version) : null;
      if (tab) symbolize = (addr, mod) => {
        const p = mod.path || mod.name || '';
        if (/(^|\/)splunkd$/.test(p)) {
          const r = E.lookupSymbolAt(tab, addr - mod.start);
          if (r && r.off < 0x100000 && !/^(_init|_fini|_start)$/.test(r.name)) {
            return r.off ? r.name + ' +0x' + r.off.toString(16) : r.name;
          }
        }
        return null; // fall back to the symbol printed in the dump
      };
    } catch (e) { /* version optional */ }

    const agg = new Map();
    const add = (text) => {
      if (!text || !text.trim()) return;
      let r; try { r = P.parse(text, { symbolize }); } catch (e) { return; }
      for (const s of r.stacks) { const k = s.frames.join(';'); agg.set(k, (agg.get(k) || 0) + s.value); }
    };

    $('#pstackParse').disabled = true;
    let processed = 0, formats = new Set();
    try {
      if (pasted) { add(pasted); processed++; }
      for (const f of files) {
        const archive = await looksArchive(f);
        if (archive) {
          $('#pstackStatus').textContent = 'Scanning archive ' + f.name + ' …';
          await scanArchiveText(f, (name, text) => { add(text); processed++; formats.add('splunk'); });
        } else {
          add(await f.text()); processed++;
        }
      }
      const stacks = [...agg.entries()].map(([k, v]) => ({ frames: k.split(';'), value: v })).sort((a, b) => b.value - a.value);
      const total = stacks.reduce((n, s) => n + s.value, 0);
      if (!stacks.length) { $('#pstackStatus').textContent = 'No thread stacks found in the selected file(s).'; $('#pstackSummary').innerHTML = ''; $('#pstackFlame').innerHTML = ''; return; }
      $('#pstackStatus').textContent = `parsed ${processed} file(s) · ${total} stack sample(s) · ${stacks.length} unique`;
      $('#pstackSummary').innerHTML = [
        card('Files parsed', String(processed)),
        card('Stack samples', String(total)),
        card('Unique stacks', String(stacks.length)),
      ].join('');
      F.render($('#pstackFlame'), stacks, {
        title: 'pstack — thread stacks',
        formatValue: v => `${v} sample${v === 1 ? '' : 's'}`,
        onFrame: f => {
          $('#pstackDetail').innerHTML = `<strong>${escapeHtml(f.name)}</strong><br>${f.value} sample(s) (${(100 * f.value / total).toFixed(2)}%)`;
        },
      });
    } catch (err) {
      if (err && err.name === 'AbortError') { $('#pstackStatus').textContent = 'Stopped.'; return; }
      console.error(err);
      $('#pstackStatus').textContent = 'Error: ' + err.message;
    } finally {
      if (currentToken === token) currentToken = null;
      $('#pstackParse').disabled = false;
    }
  }

  function stopPstack() {
    if (currentToken && !currentToken.aborted) { currentToken.aborted = true; $('#pstackStatus').textContent = 'Stopping…'; }
    else { $('#pstackStatus').textContent = 'Nothing running.'; }
  }

  function clearPstack() {
    if (currentToken) currentToken.aborted = true;
    $('#pstackStatus').textContent = '';
    $('#pstackSummary').innerHTML = '';
    $('#pstackFlame').innerHTML = '';
    $('#pstackDetail').textContent = 'Click a frame to zoom in · Reset Zoom / Search at the top · hover for details.';
    $('#pstackText').value = '';
    $('#pstackFiles').value = '';
    $('#pstackFolder').value = '';
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }

  let lastFileKey = '';
  function fileKey(fileList) {
    return [...fileList].map(f => (f.webkitRelativePath || f.name) + ':' + f.size).join('|');
  }
  function activeFiles() {
    if (activeInput === 'folder') return $('#folder').files || [];
    if (activeInput === 'files') return $('#files').files || [];
    return $('#files').files.length ? $('#files').files : ($('#folder').files || []);
  }

  function clearResults() {
    lastModel = null;
    $('#results').style.display = 'none';
    $('#summary').innerHTML = '';
    $('#chart').innerHTML = '';
    $('#leaks').innerHTML = '';
    $('#stackTable tbody').innerHTML = '';
    $('#flame').innerHTML = '';
    $('#frameDetail').textContent = 'Click a frame to zoom in · Reset Zoom / Search at the top · hover for details.';
    $('#progress').style.width = '0%';
    $('#progressWrap').style.display = 'none';
    $('#pidField').style.display = 'none';
    $('#pidSelect').innerHTML = '';
    setStatus('');
  }
  function clearInputs() {
    $('#files').value = '';
    $('#folder').value = '';
    lastSource = null;
    lastFileKey = '';
  }
  function newSelection(which) {
    activeInput = which;
    if (currentToken) currentToken.aborted = true;
    lastSource = null;
    lastFileKey = '';
    clearResults();
  }
  function stopRun() {
    if (currentToken && !currentToken.aborted) {
      currentToken.aborted = true;
      setStatus('Stopping…', true);
    } else {
      setStatus('Nothing running.');
    }
  }
  function clearAll() {
    if (currentToken) currentToken.aborted = true;
    clearInputs();
    clearResults();
    setStatus('Cleared.');
  }

  function populatePids(model) {
    const field = $('#pidField'), sel = $('#pidSelect');
    if (model.pids && model.pids.length > 1) {
      sel.innerHTML = model.pids.map(p =>
        `<option value="${p.pid}" ${p.pid === model.manifest.pid ? 'selected' : ''}>pid ${p.pid}, ${p.snapshots} snapshots</option>`).join('');
      field.style.display = '';
    } else {
      field.style.display = 'none';
    }
  }

  function highlightFlame(q) {
    const rects = $('#flame').querySelectorAll('rect');
    const query = (q || '').toLowerCase();
    let hits = 0;
    rects.forEach(r => {
      const g = (r.closest && r.closest('g')) || r.parentNode;
      const t = (g && g.querySelector && g.querySelector('title')) || r.querySelector('title');
      // title format: "name (value, pct%)" — strip the trailing (…) part
      const name = t ? t.textContent.replace(/\s*\([^()]*\)\s*$/, '') : '';
      const m = query && name.toLowerCase().includes(query);
      if (m) hits++;
      r.setAttribute('opacity', (!query || m) ? '1' : '0.15');
      r.setAttribute('stroke', m ? '#ffffff' : '#0b0f18');
      r.setAttribute('stroke-width', m ? '1.3' : '0.5');
    });
    $('#status').textContent = query ? `${hits} frame(s) highlighted.` : '';
  }

  // ------------------------------------------------------------------ run
  async function run(pid) {
    const fileList = activeFiles();
    if (!fileList || !fileList.length) { setStatus('Choose a heap .tar / .tar.gz / .tar.xz or the extracted folder first.'); return; }
    const version = $('#version').value;
    const key = fileKey(fileList);
    if (key !== lastFileKey) { lastSource = null; lastFileKey = key; }
    const token = { aborted: false };
    currentToken = token;
    $('#run').disabled = true;
    $('#progressWrap').style.display = 'block';
    $('#progress').style.width = '0%';
    try {
      const symbols = await getSymbols(version);
      const src = lastSource || await buildSource(fileList, msg => setStatus(msg, true));
      lastSource = src;
      setStatus('Analyzing ' + src.files.length.toLocaleString() + ' heap files …', true);
      const model = await E.analyze({
        files: src.files, readText: src.readText, readHead: src.readHead, symbols,
        pid: pid == null ? null : pid,
        prepare: src.prepare,
        signal: token,
        maxSamples: src.streamed ? 30 : 60,
        topN: +$('#topN').value || 25,
        onProgress: p => {
          const pct = p.total ? Math.round(100 * p.done / p.total) : 0;
          $('#progress').style.width = pct + '%';
          setStatus(`${p.phase} … ${p.done}/${p.total}`, true);
        },
      });
      if (token.aborted) { setStatus('Stopped.'); return; }
      setStatus('Done.', false);
      $('#progress').style.width = '100%';
      renderResults(model);
      populatePids(model);
    } catch (err) {
      if (err && err.name === 'AbortError') { setStatus('Stopped.'); return; }
      console.error(err);
      setStatus('Error: ' + err.message);
    } finally {
      if (currentToken === token) currentToken = null;
      $('#run').disabled = false;
    }
  }

  function download(name, text, type) {
    const blob = new Blob([text], { type: type || 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  function downloadSvg(container, name, interactive) {
    const svg = container.querySelector('svg');
    if (!svg) { setStatus('Nothing to export yet.'); return; }
    let text;
    if (interactive && F.exportStandalone) {
      // standalone flamegraph.pl-style file: click-to-zoom, search, hover details
      text = F.exportStandalone(svg);
    } else {
      text = '<?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(svg);
    }
    download(name, text, 'image/svg+xml');
  }

  // ------------------------------------------------------------------ init
  document.addEventListener('DOMContentLoaded', () => {
    initVersions();
    const b = $('#build');
    if (b) b.textContent = versions.length + ' symbol versions';
    $('#run').addEventListener('click', () => run());
    $('#pidSelect').addEventListener('change', e => run(+e.target.value));
    $('#version').addEventListener('change', () => { if (lastModel) run(lastModel.manifest.pid); });
    $('#flameSearch').addEventListener('input', e => highlightFlame(e.target.value));
    $('#exportJson').addEventListener('click', () => {
      if (lastModel) download(`heap-analysis-pid${lastModel.manifest.pid}.json`, JSON.stringify(lastModel, null, 2));
    });
    $('#files').addEventListener('change', () => {
      newSelection('files');
      const n = $('#files').files.length;
      if (n) setStatus(`${n} file(s) selected.`);
    });
    $('#folder').addEventListener('change', () => {
      newSelection('folder');
      const n = $('#folder').files.length;
      if (n) setStatus(`${n} file(s) in folder.`);
    });
    $('#stop').addEventListener('click', stopRun);
    $('#clear').addEventListener('click', clearAll);
    const dz = $('#drop');
    dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('over'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('over'));
    dz.addEventListener('drop', e => {
      e.preventDefault(); dz.classList.remove('over');
      if (e.dataTransfer.files.length) {
        // pipeline drop into the file input
        $('#files').files = e.dataTransfer.files;
        setStatus(`${e.dataTransfer.files.length} file(s) dropped.`);
      }
    });
    $('#pstackParse').addEventListener('click', runPstack);
    $('#pstackStop').addEventListener('click', stopPstack);
    $('#pstackClear').addEventListener('click', clearPstack);
    $('#exportChart').addEventListener('click', () => downloadSvg($('#chart'), 'heap-growth.svg'));
    $('#exportFlame').addEventListener('click', () => downloadSvg($('#flame'), 'heap-flamegraph.svg', true));
    $('#exportPstackFlame').addEventListener('click', () => downloadSvg($('#pstackFlame'), 'pstack-flamegraph.svg', true));
    $('#pstackFiles').addEventListener('change', () => {
      const files = [...$('#pstackFiles').files];
      const names = files.map(f => f.name).join(' ');
      const d = detectVersion(names);
      if (d) $('#pstackVersion').value = d;
      if (files.length) $('#pstackStatus').textContent = files.length + ' file(s) selected.' + (d ? ' Detected version ' + d + '.' : '');
    });
    $('#pstackFolder').addEventListener('change', () => {
      const files = [...$('#pstackFolder').files];
      const names = files.map(f => f.webkitRelativePath || f.name).join(' ');
      const d = detectVersion(names);
      if (d) $('#pstackVersion').value = d;
      if (files.length) $('#pstackStatus').textContent = files.length + ' file(s) in folder.' + (d ? ' Detected version ' + d + '.' : '');
    });
    $('#tabHeap').addEventListener('click', () => switchTab('heap'));
    $('#tabPstack').addEventListener('click', () => switchTab('pstack'));
  });

  function switchTab(which) {
    $('#panelHeap').style.display = which === 'heap' ? 'block' : 'none';
    $('#panelPstack').style.display = which === 'pstack' ? 'block' : 'none';
    $('#tabHeap').classList.toggle('active', which === 'heap');
    $('#tabPstack').classList.toggle('active', which === 'pstack');
  }
})();
