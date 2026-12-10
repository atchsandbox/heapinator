/*
 * Headless render test: run the engine against a real capture and render the
 * charts + flamegraph SVG using a tiny DOM shim, writing them to tools/out/.
 *
 *   tools/node/bin/node tools/test_render.js [heapdir] [version] [pid]
 */
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');

// ---- minimal DOM shim -------------------------------------------------------
function makeEl(tag) {
  const e = {
    tag, attrs: {}, children: [], _text: '', style: {}, clientWidth: 1000,
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener() {},
    set textContent(v) { this._text = v; },
    get textContent() { return this._text; },
    set innerHTML(v) { this.children = []; },
    get innerHTML() { return ''; },
  };
  return e;
}
function serialize(e) {
  if (e._text && !e.children.length) return e._text;
  const attrs = Object.entries(e.attrs).map(([k, v]) => ` ${k}="${String(v).replace(/"/g, '&quot;')}"`).join('');
  const kids = e.children.map(serialize).join('');
  return `<${e.tag}${attrs}>${e._text || ''}${kids}</${e.tag}>`;
}
global.document = {
  createElementNS: (ns, tag) => makeEl(tag),
  createElement: (tag) => makeEl(tag),
};
global.window = global;

const engine = require(path.join(ROOT, 'js', 'engine.js'));
require(path.join(ROOT, 'js', 'charts.js'));
require(path.join(ROOT, 'js', 'flamegraph.js'));

function loadSymbols(version) {
  require(path.join(ROOT, 'data', 'symbols', version + '.js'));
  return engine.buildSymbolTable(global.SHA_SYMBOLS[version]);
}

async function main() {
  const heapdir = process.argv[2] || (() => {
    const up = path.resolve(ROOT, '..');
    let fallback = null;
    for (const n of fs.readdirSync(up)) {
      const h = path.join(up, n, 'heap');
      if (!fs.existsSync(h) || !fs.statSync(h).isDirectory()) continue;
      if (/heap_data/i.test(n)) return h;
      if (!fallback) fallback = h;
    }
    return fallback;
  })();
  if (!heapdir) {
    console.log('  (skip render test — no local heap capture found next to the project; data is never committed)');
    process.exit(0);
  }
  const version = process.argv[3] || '10.4.0';
  const outdir = path.join(__dirname, 'out');
  fs.mkdirSync(outdir, { recursive: true });

  const symbols = loadSymbols(version);
  const names = fs.readdirSync(heapdir).filter(n => n.endsWith('.heap'));
  const files = names.map(n => ({ name: n, size: fs.statSync(path.join(heapdir, n)).size }));
  const readFull = p => fs.promises.readFile(path.join(heapdir, p), 'utf8');
  const readHead = (p, n) => new Promise((res, rej) => {
    fs.open(path.join(heapdir, p), 'r', (e, fd) => {
      if (e) return rej(e);
      const b = Buffer.alloc(n);
      fs.read(fd, b, 0, n, 0, (e2, br) => { fs.close(fd, () => {}); e2 ? rej(e2) : res(b.slice(0, br).toString('utf8')); });
    });
  });

  const model = await engine.analyze({ files, readText: readFull, readHead, symbols, stride: 40, topN: 12 });
  console.log('model:', { pid: model.manifest.pid, peak: model.totals.peak, leaks: model.stacks.filter(s => s.leak).length });

  const c1 = makeEl('div');
  global.SHACharts.growthChart(c1, model);
  const growthSvg = serialize(c1.children[0]);
  fs.writeFileSync(path.join(outdir, 'growth.svg'), growthSvg);

  const c2 = makeEl('div');
  const flameStacks = model.flame.map(fs2 => ({ frames: fs2.frames.map(f => f.fn || `${f.mod}+0x${f.vaddr.toString(16)}`), value: fs2.value }));
  global.SHAFlame.render(c2, flameStacks, {});
  const flameSvg = serialize(c2.children[0]);
  fs.writeFileSync(path.join(outdir, 'flame.svg'), flameSvg);

  console.log('growth.svg bytes:', growthSvg.length, ' rects/lines:', (growthSvg.match(/<path|<line/g) || []).length);
  console.log('flame.svg  bytes:', flameSvg.length, ' rects:', (flameSvg.match(/<rect/g) || []).length);
  console.log('flame.svg contains journal fn:', /WritableJournalSliceDirectory|WritableZstdStream|ZSTD_compressStream/.test(flameSvg));
  console.log('wrote', outdir);
}
main().catch(e => { console.error(e); process.exit(2); });
