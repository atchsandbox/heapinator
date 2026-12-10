/*
 * Verify cooperative cancellation: analyze() must stop promptly with an
 * AbortError when the signal is set.
 *   tools/node/bin/node tools/test_abort.js
 */
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
global.window = global;
const E = require(path.join(ROOT, 'js', 'engine.js'));

function loadSymbols(v) {
  require(path.join(ROOT, 'data', 'symbols', v + '.js'));
  return E.buildSymbolTable(global.SHA_SYMBOLS[v]);
}

async function main() {
  const up = path.resolve(ROOT, '..');
  let heapdir = null;
  for (const n of fs.readdirSync(up)) {
    const h = path.join(up, n, 'heap');
    if (!fs.existsSync(h) || !fs.statSync(h).isDirectory()) continue;
    if (/heap_data/i.test(n)) { heapdir = h; break; }
    if (!heapdir) heapdir = h;
  }
  if (!heapdir) { console.log('  (skip abort test — no local heap capture found; data is never committed)'); process.exit(0); }
  const symbols = loadSymbols('10.4.0');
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

  const token = { aborted: false };
  let abortedAt = 0;
  const t0 = Date.now();
  try {
    await E.analyze({
      files, readText: readFull, readHead, symbols, stride: 20, signal: token,
      onProgress: p => { if (!token.aborted && p.phase === 'scan' && p.done > 150) { token.aborted = true; abortedAt = p.done; } },
    });
    console.log('  FAIL  analyze did not abort');
    process.exit(1);
  } catch (e) {
    if (e && e.name === 'AbortError') {
      console.log(`  PASS  aborted after ${abortedAt} file(s) in ${Date.now() - t0}ms`);
      process.exit(0);
    }
    console.log('  FAIL  wrong error: ' + e);
    process.exit(1);
  }
}
main();
