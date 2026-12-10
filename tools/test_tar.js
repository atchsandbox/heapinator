/*
 * Validate the two tar ingestion paths used by the browser:
 *   (a) uncompressed .tar  -> engine.indexTar (streaming slices)
 *   (b) .tar.gz            -> engine.gunzip + engine.parseTar
 *
 *   tools/node/bin/node tools/test_tar.js <dir-with-subset-of-heap-files> <version>
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const ROOT = path.resolve(__dirname, '..');
global.window = global;
const engine = require(path.join(ROOT, 'js', 'engine.js'));

function loadSymbols(version) {
  require(path.join(ROOT, 'data', 'symbols', version + '.js'));
  return engine.buildSymbolTable(global.SHA_SYMBOLS[version]);
}

// File-like shim: .size and .slice(start,end).arrayBuffer()
function fakeFile(buf) {
  return {
    size: buf.length,
    slice(s, e) {
      return { arrayBuffer: async () => {
        const v = buf.subarray(s, e);
        return v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength);
      } };
    },
  };
}

function tarEntrySource(entries) {
  return {
    files: entries.map(e => ({ name: e.name, size: e.data.length })),
    readHead: (n, k) => {
      const e = entries.find(x => x.name === n);
      return Promise.resolve(new TextDecoder().decode(e.data.subarray(0, Math.min(k, e.data.length))));
    },
    readText: (n) => {
      const e = entries.find(x => x.name === n);
      return Promise.resolve(new TextDecoder().decode(e.data));
    },
  };
}

async function analyzeSource(src, symbols) {
  return engine.analyze({ files: src.files, readText: src.readText, readHead: src.readHead, symbols, stride: 1, topN: 6 });
}

async function main() {
  const dir = process.argv[2];
  const version = process.argv[3] || '10.4.0';
  const tarPath = path.join(__dirname, 'out', 'subset.tar');
  if (!fs.existsSync(tarPath)) {
    console.log('  (skip tar tests — fixtures not built; build them with tools/run-tests.sh and a local capture)');
    process.exit(0);
  }
  const symbols = loadSymbols(version);
  const tarBuf = fs.readFileSync(tarPath);
  const gzBuf = zlib.gzipSync(tarBuf);

  console.log('tar bytes', tarBuf.length, 'gz bytes', gzBuf.length);

  // (a) streaming index over File shim
  const ff = fakeFile(tarBuf);
  const idx = await engine.indexTar(ff);
  console.log('indexTar entries:', idx.length, idx.slice(0, 2).map(e => e.name + '@' + e.start));

  // build a reader over the streamed entries (read via slice, like the browser)
  const streamSrc = {
    files: idx.map(e => ({ name: e.name, size: e.size })),
    readHead: (n, k) => { const e = idx.find(x => x.name === n); return ff.slice(e.start, e.start + Math.min(k, e.size)).arrayBuffer().then(ab => new TextDecoder().decode(new Uint8Array(ab))); },
    readText: (n) => { const e = idx.find(x => x.name === n); return ff.slice(e.start, e.start + e.size).arrayBuffer().then(ab => new TextDecoder().decode(new Uint8Array(ab))); },
  };
  const m1 = await analyzeSource(streamSrc, symbols);
  // (b) gunzip + parseTar
  const raw = await engine.gunzip(new Uint8Array(gzBuf));
  const list = engine.parseTar(raw);
  const m2 = await analyzeSource(tarEntrySource(list), symbols);

  const rep = (tag, m) => {
    const leak = m.stacks.find(s => s.leak);
    const leakFn = leak && leak.frames.find(f => f.fn);
    console.log(`${tag}: pid=${m.manifest.pid} snapshots=${m.manifest.snapshots} peak=${(m.totals.peak / 1e9).toFixed(2)}GB leak=${leak ? leakFn.fn : 'none'}`);
    return m;
  };
  rep('stream(.tar) ', m1);
  rep('gunzip(.gz) ', m2);

  // both ingestion paths must agree (multi-pid captures: snapshots counts the
  // selected pid only, so compare the two paths against each other)
  let ok = m1.manifest.pid === m2.manifest.pid &&
    m1.manifest.snapshots === m2.manifest.snapshots &&
    m1.manifest.snapshots > 0 &&
    m1.totals.peak === m2.totals.peak && m2.totals.peak > 0;

  // long-path fixtures (GNU @LongLink and PAX) — these were the original failure
  for (const f of ['longname.tar', 'longpax.tar']) {
    const p = path.join(__dirname, 'out', f);
    if (!fs.existsSync(p)) { console.log(`  (skip ${f} — fixture not built)`); continue; }
    const b = fs.readFileSync(p);
    const ix = await engine.indexTar(fakeFile(b));
    const pl = engine.parseTar(b);
    const good = ix.length === 3 && pl.length === 3;
    console.log(`  ${good ? 'PASS' : 'FAIL'}  long-name tar ${f} (indexTar ${ix.length}, parseTar ${pl.length})`);
    if (!good) ok = false;
  }

  console.log(ok ? 'PASS tar ingestion' : 'FAIL tar ingestion');
  process.exit(ok ? 0 : 1);
}
main().catch(e => { console.error(e); process.exit(2); });
