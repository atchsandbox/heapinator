/*
 * Compressed-archive ingestion test (xz + gzip), mirroring the browser's
 * streamed two-pass source.  tools/node/bin/node tools/test_xz.js
 */
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
global.window = global;
const E = require(path.join(ROOT, 'js', 'engine.js'));
const XZ = require(path.join(ROOT, 'js', 'vendor', 'xz-decompress.min.js'));

function loadSymbols(v) {
  require(path.join(ROOT, 'data', 'symbols', v + '.js'));
  return E.buildSymbolTable(global.SHA_SYMBOLS[v]);
}

function makeStreamFactory(buf, kind) {
  return () => {
    const s = new Blob([buf]).stream();
    if (kind === 'gzip') return s.pipeThrough(new DecompressionStream('gzip'));
    return new XZ.XzReadableStream(s);
  };
}

async function analyzeFixture(file, kind, symbols) {
  const buf = fs.readFileSync(file);
  const mk = makeStreamFactory(buf, kind);
  const td = new TextDecoder();

  const order = [];
  await E.scanTarStream(mk(), (name, size) => {
    const item = { name, size, parts: [], len: 0 };
    order.push(item);
    return {
      write: c => { if (item.len < 2048) { const t = c.subarray(0, Math.min(c.length, 2048 - item.len)); item.parts.push(t); item.len += t.length; } },
      end: () => {},
    };
  });
  const heads = new Map(order.map(it => [it.name, td.decode(E.concatBytes(it.parts))]));
  const cache = new Map();
  const prepare = async names => {
    const need = new Set(names);
    const pm = new Map();
    await E.scanTarStream(mk(), name => {
      if (!need.has(name)) return null;
      const p = []; pm.set(name, p);
      return { write: c => p.push(c), end: () => {} };
    });
    for (const n of need) { const p = pm.get(n); if (p) cache.set(n, td.decode(E.concatBytes(p))); }
  };

  return E.analyze({
    files: order.map(it => ({ name: it.name, size: it.size })),
    readHead: n => Promise.resolve(heads.get(n) || ''),
    readText: n => Promise.resolve(cache.get(n) || ''),
    prepare, maxSamples: 8, symbols,
  });
}

async function main() {
  const symbols = loadSymbols('10.4.0');
  let ok = true;
  for (const [f, kind] of [['tools/out/subset.tar.xz', 'xz'], ['tools/out/subset.tar.gz', 'gzip']]) {
    const p = path.join(ROOT, f);
    if (!fs.existsSync(p)) { console.log(`  (skip ${f} — fixture not built)`); continue; }
    const m = await analyzeFixture(p, kind, symbols);
    const good = m.manifest.snapshots > 0 && m.totals.peak > 0 && m.stacks.length > 0;
    console.log(`  ${good ? 'PASS' : 'FAIL'}  ${kind} ${f} -> pid ${m.manifest.pid}, snapshots ${m.manifest.snapshots}, peak ${(m.totals.peak / 1e9).toFixed(2)}GB`);
    if (!good) ok = false;
  }
  console.log(ok ? 'PASS compressed ingestion' : 'FAIL compressed ingestion');
  process.exit(ok ? 0 : 1);
}
main().catch(e => { console.error(e); process.exit(2); });
