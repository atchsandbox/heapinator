/* Splunk Heap Analyzer — flamegraph renderer (SVG, no dependencies). */
(function (root) {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';

  function el(tag, attrs, text) {
    const e = document.createElementNS(NS, tag);
    if (attrs) for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }

  function hashHue(s) {
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return h % 360;
  }

  function colorFor(name, depth) {
    const h = hashHue(name);
    const l = 32 + (depth % 3) * 9;
    return `hsl(${h} 58% ${l}%)`;
  }

  function humanBytes(b) {
    if (b >= 1e9) return (b / 1e9).toFixed(3) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(2) + ' MB';
    if (b >= 1e3) return (b / 1e3).toFixed(1) + ' KB';
    return b + ' B';
  }

  // stacks: [{frames:[string], value:number}]  frames leaf-last (as in jemalloc records)
  function buildTrie(stacks) {
    const root = { name: '(all)', value: 0, children: new Map() };
    for (const st of stacks) {
      const v = st.value;
      if (!v || !st.frames || !st.frames.length) continue;
      root.value += v;
      let node = root;
      for (const f of st.frames) {
        let c = node.children.get(f);
        if (!c) { c = { name: f, value: 0, children: new Map() }; node.children.set(f, c); }
        c.value += v;
        node = c;
      }
    }
    return root;
  }

  // Root-at-bottom order: reverse the frame order so the leaf (allocation site) is on top.
  function prepare(stacks) {
    return stacks.map(s => ({ value: s.value, frames: (s.frames || []).slice().reverse() }));
  }

  function layout(node, depth, x, width, out, minW, maxFrames) {
    if (out.length >= maxFrames) return;
    out.push({ name: node.name, depth, x, width, value: node.value });
    const kids = [...node.children.values()].sort((a, b) => b.value - a.value);
    let cx = x;
    for (const k of kids) {
      const w = node.value ? width * (k.value / node.value) : 0;
      if (w >= minW) layout(k, depth + 1, cx, w, out, minW, maxFrames);
      cx += w;
    }
  }

  function render(container, stacks, opts) {
    opts = opts || {};
    container.innerHTML = '';
    if (!stacks || !stacks.length) { container.innerHTML = '<p class="muted">No stack data.</p>'; return; }
    const trie = buildTrie(prepare(stacks));
    if (!trie.value) { container.innerHTML = '<p class="muted">No stack data.</p>'; return; }

    const W = Math.max(600, container.clientWidth || 1000);
    const frameH = opts.frameH || 18;
    const minW = opts.minWidth || 0.2;
    const out = [];
    layout(trie, 0, 0, W, out, minW, opts.maxFrames || 40000);
    const maxDepth = out.reduce((m, f) => Math.max(m, f.depth), 0);
    const H = (maxDepth + 1) * frameH + 4;
    const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, class: 'flame' });

    const fmtPct = v => ((v / trie.value) * 100).toFixed(2) + '%';
    for (const f of out) {
      if (f.depth === 0) continue; // skip synthetic root
      const y = H - (f.depth + 1) * frameH;
      const rect = el('rect', {
        x: f.x.toFixed(2), y, width: Math.max(0.4, f.width - 0.4).toFixed(2), height: frameH - 1,
        fill: colorFor(f.name, f.depth), stroke: '#0b0f18', 'stroke-width': 0.5, rx: 1.5,
      });
      const title = el('title', null, `${f.name}\n${humanBytes(f.value)}  (${fmtPct(f.value)})`);
      rect.appendChild(title);
      if (opts.onFrame) {
        rect.style.cursor = 'pointer';
        rect.addEventListener('click', () => opts.onFrame(f));
      }
      svg.appendChild(rect);
      if (f.width > 44) {
        const label = f.name.length > Math.floor(f.width / 6.2)
          ? f.name.slice(0, Math.max(3, Math.floor(f.width / 6.2) - 1)) + '…'
          : f.name;
        svg.appendChild(el('text', {
          x: (f.x + 3).toFixed(2), y: y + frameH - 5, fill: '#0b0f18',
          'font-size': 10.5, 'font-family': 'ui-monospace, monospace',
          'pointer-events': 'none',
        }, label));
      }
    }
    container.appendChild(svg);
    return svg;
  }

  root.SHAFlame = { render, buildTrie, prepare, humanBytes };
})(typeof window !== 'undefined' ? window : globalThis);
