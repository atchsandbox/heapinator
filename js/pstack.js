/*
 * Splunk Heap Analyzer — pstack / jstack / folded-stack parsing.
 * Turns raw stack dumps into weighted stacks for the flamegraph renderer.
 *
 * Output: { format, total, stacks: [{ frames:[string], value:number }] }
 *   frames are leaf-first (as printed), which SHAFlame.prepare() reverses so the
 *   flamegraph is drawn root-at-bottom.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SHAPstack = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function detectFormat(text) {
    const lines = text.split('\n').filter(l => l.trim());
    if (!lines.length) return 'unknown';
    for (const l of lines.slice(0, 600)) {
      if (/^PID\s+\d+\s*-\s*process/.test(l) || /^TID\s+\d+:/.test(l)) return 'splunk';
    }
    let folded = 0, hash = 0, at = 0, thread = 0;
    for (const l of lines.slice(0, 400)) {
      if (/;/.test(l) && /\s\d+$/.test(l)) folded++;
      if (/^\s*#\d+\s/.test(l)) hash++;
      if (/^\s+at\s/.test(l)) at++;
      if (/^".*"\s/.test(l) || /^Thread\s+\d+/.test(l)) thread++;
    }
    if (folded > hash && folded > at) return 'folded';
    if (at > 0) return 'java';
    if (hash > 0) return 'pstack';
    if (thread > 0) return 'pstack';
    return 'unknown';
  }

  // Splunk stack-collector format:
  //   PID 113882 - process module memory map
  //   0x000055f8cbdec000-0x000055f8d4aa2000 splunkd
  //     [sha1]
  //     /appl/splunk/bin/splunkd
  //   PID 113882 - process
  //   TID 113882:
  //   #0  0x00007f5de272b4f9 syscall
  //   #1  0x000055f8d2303265 _ZN9EventLoop3runEv
  function parseSplunk(text, opts) {
    const modules = [];
    const stacks = [];
    let cur = null;
    let inMap = false;
    const flush = () => { if (cur && cur.frames.length) stacks.push(cur); cur = null; };
    const lines = text.split('\n');
    for (const raw of lines) {
      const line = raw.replace(/\r$/, '');
      if (!line.trim()) continue;

      if (/^PID\s+\d+\s*-\s*process module memory map/.test(line)) { inMap = true; modules.length = 0; flush(); continue; }
      if (/^PID\s+\d+\s*-\s*process\b/.test(line)) { inMap = false; flush(); cur = { frames: [] }; continue; }

      if (inMap) {
        const m = /^(0x[0-9a-f]+)-(0x[0-9a-f]+)\s+(\S+)/i.exec(line);
        if (m) { modules.push({ start: parseInt(m[1], 16), end: parseInt(m[2], 16), name: m[3], path: null }); continue; }
        const p = /^\s+(\/\S.*)$/.exec(line);
        if (p && modules.length && !modules[modules.length - 1].path) modules[modules.length - 1].path = p[1];
        continue;
      }

      const t = /^TID\s+(\d+):/.exec(line);
      if (t) { flush(); cur = { tid: +t[1], frames: [] }; continue; }

      const fr = /^#\d+\s+(0x[0-9a-f]+)\s*(.*)$/.exec(line);
      if (fr) {
        if (!cur) cur = { frames: [] };
        const addr = parseInt(fr[1], 16);
        const inline = fr[2].trim();
        let mod = null;
        for (const mm of modules) if (addr >= mm.start && addr < mm.end) { mod = mm; break; }
        let label = null;
        if (opts && opts.symbolize && mod) label = opts.symbolize(addr, mod);
        if (!label) label = inline || (mod ? mod.name + '+0x' + (addr - mod.start).toString(16) : fr[1]);
        cur.frames.push(label);
      }
    }
    flush();
    return { format: 'splunk', modules, stacks };
  }

  // "#0  0x00007f.. in poll () from /lib/libc.so.6"
  // "#2  0x000055.. in main () at x.c:1"
  // "0x00007f.. <symbol+0x1>"
  function frameName(line) {
    let s = line.replace(/^\s*#\d+\s+/, '').trim();
    const inIdx = s.indexOf(' in ');
    if (inIdx >= 0) {
      s = s.slice(inIdx + 4);
      const cut = s.search(/\s+\(|\s+at\s/);
      if (cut >= 0) s = s.slice(0, cut);
      return s.trim() || line.trim();
    }
    const at = s.search(/\s+at\s/);
    if (at >= 0) s = s.slice(0, at);
    const from = s.search(/\s+from\s/);
    if (from >= 0) s = s.slice(0, from);
    // eu-stack style: "0x.. symbol+0x.."
    const m = /^(?:0x[0-9a-f]+|<[^>]*>)\s+(.*)$/.exec(s);
    if (m) return m[1].trim();
    return s.trim();
  }

  function parsePstack(text) {
    const stacks = [];
    let cur = null;
    const lines = text.split('\n');
    for (const raw of lines) {
      const line = raw.replace(/\r$/, '');
      if (!line.trim()) continue;
      if (/^Thread\s+\d+/.test(line) || /^(Thread \d+ )?\(?LWP/.test(line)) {
        if (cur && cur.frames.length) stacks.push(cur);
        cur = { frames: [] };
        continue;
      }
      if (/^\s*#\d+\s/.test(line)) {
        if (!cur) cur = { frames: [] };
        cur.frames.push(frameName(line));
      }
    }
    if (cur && cur.frames.length) stacks.push(cur);
    return stacks;
  }

  function parseJava(text) {
    const stacks = [];
    let cur = null;
    for (const raw of text.split('\n')) {
      const line = raw.replace(/\r$/, '');
      if (/^".*"\s/.test(line)) {
        if (cur && cur.frames.length) stacks.push(cur);
        cur = { frames: [line.replace(/^"/, '').split('"')[0]] };
        continue;
      }
      const m = /^\s+at\s+(.*)$/.exec(line);
      if (m) {
        if (!cur) cur = { frames: [] };
        cur.frames.push(m[1].trim());
      }
    }
    if (cur && cur.frames.length) stacks.push(cur);
    return stacks;
  }

  function parseFolded(text) {
    const stacks = [];
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      if (!line) continue;
      const m = /^(.*)\s+(\d+)$/.exec(line);
      if (!m) continue;
      const frames = m[1].split(';').map(s => s.trim()).filter(Boolean);
      if (frames.length) stacks.push({ frames, count: parseInt(m[2], 10) });
    }
    return stacks;
  }

  function aggregate(stacks) {
    const map = new Map();
    for (const s of stacks) {
      const key = s.frames.join(';');
      map.set(key, (map.get(key) || 0) + (s.count || 1));
    }
    const out = [];
    for (const [key, value] of map) out.push({ frames: key.split(';'), value });
    out.sort((a, b) => b.value - a.value);
    return out;
  }

  function parse(text, opts) {
    const format = detectFormat(text);
    if (format === 'splunk') {
      const r = parseSplunk(text, opts);
      const stacks = aggregate(r.stacks);
      return { format, total: stacks.reduce((n, s) => n + s.value, 0), stacks, modules: r.modules };
    }
    let raw;
    if (format === 'folded') raw = parseFolded(text);
    else if (format === 'java') raw = parseJava(text);
    else raw = parsePstack(text);
    const stacks = aggregate(raw);
    const total = stacks.reduce((n, s) => n + s.value, 0);
    return { format, total, stacks, modules: [] };
  }

  return { parse, parseSplunk, detectFormat, frameName, aggregate };
});
