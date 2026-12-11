/* Splunk Heap Analyzer — flamegraph renderer (SVG, no dependencies).
 *
 * The SVG structure follows Brendan Gregg's flamegraph.pl interactive format:
 *
 *   <svg><style/>
 *        <text id="title"> <text id="details"> <text id="unzoom">
 *        <text id="search"> <text id="matched">
 *        <g id="frames"><g><title/><rect/><text/></g>…</g>
 *   </svg>
 *
 * so that exported files, once the standard flamegraph.pl script is appended
 * (SHAFlame.exportStandalone), behave exactly like flamegraph.pl output:
 * click-to-zoom with Reset Zoom, regexp Search, hover details — same as the
 * reference 4097957_new.svg. In-app, the same structure is rendered with our
 * own scoped handlers (true re-layout zoom, no embedded script needed).
 */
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
    const root = { name: '(all)', value: 0, children: new Map(), parent: null };
    for (const st of stacks) {
      const v = st.value;
      if (!v || !st.frames || !st.frames.length) continue;
      root.value += v;
      let node = root;
      for (const f of st.frames) {
        let c = node.children.get(f);
        if (!c) { c = { name: f, value: 0, children: new Map(), parent: node }; node.children.set(f, c); }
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
    out.push({ name: node.name, depth, x, width, value: node.value, node });
    const kids = [...node.children.values()].sort((a, b) => b.value - a.value);
    let cx = x;
    for (const k of kids) {
      const w = node.value ? width * (k.value / node.value) : 0;
      if (w >= minW) layout(k, depth + 1, cx, w, out, minW, maxFrames);
      cx += w;
    }
  }

  const STYLE =
    'text{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:10.5px}' +
    '#frames>g:hover rect{stroke:#ffffff;stroke-width:1;cursor:pointer}' +
    '#unzoom,#search{cursor:pointer}' +
    '#unzoom:hover,#search:hover{text-decoration:underline}' +
    '.hide{display:none}' +
    '.parent{opacity:0.5}';

  function render(container, stacks, opts) {
    opts = opts || {};
    container.innerHTML = '';
    if (!stacks || !stacks.length) { container.innerHTML = '<p class="muted">No stack data.</p>'; return null; }
    const trie = buildTrie(prepare(stacks));
    if (!trie.value) { container.innerHTML = '<p class="muted">No stack data.</p>'; return null; }

    const W = Math.max(600, container.clientWidth || 1000);
    const frameH = opts.frameH || 18;
    const minW = opts.minWidth || 0.2;
    const maxFrames = opts.maxFrames || 40000;
    const fmtVal = opts.formatValue || humanBytes;
    const funcLabel = opts.funcLabel || 'Function: ';
    const total = trie.value;
    const pct = v => ((v / total) * 100).toFixed(2) + '%';

    let focus = null;       // zoom state: focused trie node (null = full graph)
    let searching = false;  // in-app search state
    let svgOut = null;

    function draw() {
      container.innerHTML = '';
      searching = false;
      const rootNode = focus || trie;
      const zoomed = !!focus;
      const out = [];
      layout(rootNode, 0, 0, W, out, minW, maxFrames);
      const maxDepth = out.reduce((m, f) => Math.max(m, f.depth), 0);

      // Ancestor rows (flamegraph.pl zoom view): full-width, semi-transparent,
      // ordered trie-root (top) … focus (just above the zoomed subtree).
      const ancRows = [];
      if (zoomed) { let n = focus; while (n) { ancRows.push(n); n = n.parent; } ancRows.reverse(); }
      const rows = ancRows.length + maxDepth + (zoomed ? 0 : 1);
      const topPad = 32, botPad = 22;
      const H = topPad + rows * frameH + botPad;
      const yOf = r => H - botPad - (rows - r) * frameH;

      const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, class: 'flame' });
      svg.appendChild(el('style', null, STYLE));

      const titleEl = el('text', { id: 'title', x: W / 2, y: 20, 'text-anchor': 'middle', fill: '#8b96a8' }, opts.title || '');
      const detailsEl = el('text', { id: 'details', x: 10, y: H - 7, fill: '#8b96a8' }, ' ');
      const unzoomEl = el('text', { id: 'unzoom', x: 10, y: 20, fill: '#58a6ff', class: zoomed ? '' : 'hide' }, 'Reset Zoom');
      const searchEl = el('text', { id: 'search', x: W - 10, y: 20, fill: '#58a6ff', 'text-anchor': 'end' }, 'Search');
      const matchedEl = el('text', { id: 'matched', x: W - 10, y: H - 7, fill: '#8b96a8', 'text-anchor': 'end', class: 'hide' }, ' ');
      svg.appendChild(titleEl); svg.appendChild(detailsEl); svg.appendChild(unzoomEl);
      svg.appendChild(searchEl); svg.appendChild(matchedEl);

      const framesG = el('g', { id: 'frames' });
      svg.appendChild(framesG);
      const searchRows = []; // {rect, fill, name} for in-app search

      function label(text, width) {
        if (width <= 44) return '';
        const max = Math.floor(width / 6.2);
        return text.length > max ? text.slice(0, Math.max(3, max - 1)) + '…' : text;
      }

      function addRow(name, value, node, x, width, r, isParent) {
        const y = yOf(r);
        const g = el('g', isParent ? { class: 'parent' } : null);
        const fill = colorFor(name, r);
        const rect = el('rect', {
          x: x.toFixed(2), y: y.toFixed(2), width: Math.max(0.4, width - 0.4).toFixed(2),
          height: frameH - 1, fill, stroke: '#0b0f18', 'stroke-width': 0.5, rx: 1.5,
        });
        rect.style.cursor = 'pointer';
        g.appendChild(el('title', null, `${name} (${fmtVal(value)}, ${pct(value)})`));
        g.appendChild(rect);
        g.appendChild(el('text', { x: (x + 3).toFixed(2), y: (y + frameH - 5).toFixed(2), fill: '#0b0f18', 'pointer-events': 'none' }, label(name, width)));
        g.addEventListener('mouseover', () => { detailsEl.textContent = funcLabel + name; });
        g.addEventListener('mouseout', () => { detailsEl.textContent = ' '; });
        g.addEventListener('click', () => {
          if (isParent) {
            if (node === trie) { focus = null; draw(); }
            else if (node !== focus) { focus = node; draw(); }
            return;
          }
          if (opts.onFrame) opts.onFrame({ name, value });
          if (node && node !== rootNode && node.children.size) { focus = node; draw(); }
        });
        framesG.appendChild(g);
        searchRows.push({ rect, fill, name });
      }

      // ancestor rows on top
      ancRows.forEach((n, i) => addRow(n === trie ? 'all' : n.name, n.value, n, 0, W, i, true));
      // root frame ('all', full width) when not zoomed
      if (!zoomed) addRow('all', trie.value, trie, 0, W, maxDepth, false);
      // zoomed subtree / full subtree
      for (const f of out) {
        if (f.depth === 0) continue; // root handled above (or as focus row)
        const r = zoomed ? ancRows.length + (maxDepth - f.depth) : (maxDepth - f.depth);
        addRow(f.depth === 0 ? 'all' : f.name, f.value, f.node, f.x, f.width, r, false);
      }

      unzoomEl.addEventListener('click', () => { if (zoomed) { focus = null; draw(); } });
      searchEl.addEventListener('click', () => toggleSearch());

      function resetSearch() {
        for (const s of searchRows) s.rect.setAttribute('fill', s.fill);
        matchedEl.setAttribute('class', 'hide');
        matchedEl.textContent = ' ';
        searching = false;
        searchEl.textContent = 'Search';
      }
      function toggleSearch() {
        if (searching) { resetSearch(); return; }
        let term = null;
        try { term = window.prompt('Enter a search term (regexp allowed, eg: ^ext4_)', ''); } catch (e) { return; }
        if (term == null || !term) return;
        let re;
        try { re = new RegExp(term); } catch (e) { return; }
        let hits = 0;
        for (const s of searchRows) {
          if (re.test(s.name)) { hits++; s.rect.setAttribute('fill', 'rgb(230,0,230)'); }
          else s.rect.setAttribute('fill', s.fill);
        }
        searching = true;
        searchEl.textContent = 'Reset Search';
        matchedEl.textContent = hits ? `Matched: ${hits} frame(s)` : 'No matches';
        matchedEl.setAttribute('class', '');
      }

      container.appendChild(svg);
      svgOut = svg;
    }

    draw();
    // handle for exportStandalone: always export the canonical full (unzoomed) view
    container.__flame = { reset: () => { focus = null; draw(); } };
    return svgOut;
  }

  // Serialize a live flamegraph SVG into a standalone, interactive flamegraph.pl-style
  // file: fixed width/height, onload="init(evt)" and the standard flamegraph.pl
  // script appended, so the exported SVG supports click-to-zoom / search / hover
  // when opened directly in a browser (same as 4097957_new.svg).
  function exportStandalone(svgEl) {
    if (typeof XMLSerializer === 'undefined') throw new Error('XMLSerializer not available');
    const c = svgEl.parentNode;
    if (c && c.__flame) c.__flame.reset(); // export the full, unzoomed view
    const clone = svgEl.cloneNode(true);
    const vb = String(svgEl.getAttribute('viewBox') || '0 0 1200 800').split(/[\s,]+/).map(Number);
    clone.setAttribute('width', String(vb[2] || 1200));
    clone.setAttribute('height', String(vb[3] || 800));
    clone.setAttribute('onload', 'init(evt)');
    clone.removeAttribute('class');
    let xml = new XMLSerializer().serializeToString(clone);
    const script = (typeof window !== 'undefined' && window.SHA_FLAMEGRAPH_PL_SCRIPT) || '';
    if (script) {
      xml = xml.replace(/<\/svg>\s*$/, '<script type="text/ecmascript"><![CDATA[\n' + script + '\n]]></script></svg>');
    }
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + xml;
  }

  root.SHAFlame = { render, buildTrie, prepare, humanBytes, exportStandalone };
})(typeof window !== 'undefined' ? window : globalThis);