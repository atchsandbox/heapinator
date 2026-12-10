/* Splunk Heap Analyzer — SVG charts (no dependencies). */
(function (root) {
  'use strict';

  const NS = 'http://www.w3.org/2000/svg';
  function el(tag, attrs, text) {
    const e = document.createElementNS(NS, tag);
    if (attrs) for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  const fmtGb = b => (b / 1e9).toFixed(2) + ' GB';
  const fmtMb = b => (b / 1e6).toFixed(1) + ' MB';

  function humanBytes(b) {
    if (b >= 1e9) return (b / 1e9).toFixed(2) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(1) + ' MB';
    if (b >= 1e3) return (b / 1e3).toFixed(1) + ' KB';
    return b + ' B';
  }

  // Multi-series line chart. series: [{name, color, points:[{seq,value}]}]
  // xBySeq: Map<seq, index> for x placement.
  function lineChart(container, opts) {
    container.innerHTML = '';
    const W = Math.max(560, container.clientWidth || 900);
    const H = opts.height || 320;
    const P = { l: 64, r: 120, t: 16, b: 34 };
    const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, class: 'chart' });

    const xN = opts.xCount || 1;
    const xMax = Math.max(1, xN - 1);
    let yMax = 0;
    for (const s of opts.series) for (const p of s.points) if (p.value > yMax) yMax = p.value;
    yMax = yMax || 1;
    const plotW = W - P.l - P.r, plotH = H - P.t - P.b;
    const xOf = i => P.l + (i / xMax) * plotW;
    const yOf = v => P.t + plotH - (v / yMax) * plotH;

    // grid + y labels
    const ticks = 5;
    for (let t = 0; t <= ticks; t++) {
      const v = (yMax / ticks) * t, y = yOf(v);
      svg.appendChild(el('line', { x1: P.l, y1: y, x2: P.l + plotW, y2: y, stroke: '#2a3346', 'stroke-width': 1 }));
      svg.appendChild(el('text', { x: P.l - 8, y: y + 4, 'text-anchor': 'end', fill: '#8b98ad', 'font-size': 11 }, humanBytes(v)));
    }
    // x labels
    for (let t = 0; t <= 6; t++) {
      const i = Math.round((xMax / 6) * t), x = xOf(i);
      svg.appendChild(el('line', { x1: x, y1: P.t, x2: x, y2: P.t + plotH, stroke: '#20283a', 'stroke-width': 1 }));
      svg.appendChild(el('text', { x, y: H - 12, 'text-anchor': 'middle', fill: '#8b98ad', 'font-size': 11 }, String(opts.xLabels ? opts.xLabels[i] : i)));
    }
    // series
    opts.series.forEach((s, si) => {
      let d = '';
      s.points.forEach((p, k) => {
        const x = xOf(p.x != null ? p.x : k), y = yOf(p.value);
        d += (k === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1) + ' ';
      });
      svg.appendChild(el('path', { d, fill: 'none', stroke: s.color, 'stroke-width': s.width || 1.6, opacity: s.opacity || 1 }));
      // legend
      const ly = P.t + 6 + si * 18;
      svg.appendChild(el('line', { x1: P.l + plotW + 12, y1: ly, x2: P.l + plotW + 30, y2: ly, stroke: s.color, 'stroke-width': 3 }));
      svg.appendChild(el('text', { x: P.l + plotW + 34, y: ly + 4, fill: '#c8d1e0', 'font-size': 11 }, s.name));
    });
    if (opts.title) svg.appendChild(el('text', { x: P.l, y: 12, fill: '#c8d1e0', 'font-size': 12 }, opts.title));
    container.appendChild(svg);
    return svg;
  }

  function growthChart(container, model) {
    const xBySeq = new Map(model.growth.map((g, i) => [g.seq, i]));
    const series = [{
      name: 'total live heap',
      color: '#e5e7eb',
      width: 2,
      points: model.growth.map((g, i) => ({ x: i, value: g.inuse })),
    }];
    const palette = ['#ef4444', '#f59e0b', '#38bdf8', '#a78bfa', '#22c55e'];
    model.stacks.filter(s => s.leak).slice(0, 4).forEach((s, i) => {
      series.push({
        name: shortStackName(s),
        color: palette[i % palette.length],
        width: 2,
        points: s.series.map(p => ({ x: xBySeq.get(p.seq), value: p.inuse })),
      });
    });
    lineChart(container, {
      series, xCount: model.growth.length, title: 'Live heap over snapshots (leak candidates highlighted)',
    });
  }

  const ALLOC_FRAME = /^(operator new|operator delete|malloc|calloc|realloc|free|je_malloc|je_free|_Znwm|_Znam|_ZdlPv|__libc_malloc|__libc_free)\b|jemalloc/i;

  function shortStackName(s) {
    const frames = s.frames || [];
    const f = frames.find(x => x.fn && !ALLOC_FRAME.test(x.fn)) || frames.find(x => x.fn);
    if (!f) return 'stack';
    return f.fn.replace(/\s*\+0x[0-9a-f]+$/, '').replace(/\(.*$/, '');
  }

  root.SHACharts = { lineChart, growthChart, humanBytes, shortStackName };
})(typeof window !== 'undefined' ? window : globalThis);
