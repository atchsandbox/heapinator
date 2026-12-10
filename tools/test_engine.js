/*
 * Node test harness for the engine (browser app needs no Node).
 *
 *   tools/node/bin/node tools/test_engine.js [heapdir] [version] [pid]
 *
 * Runs against a local heap capture discovered next to the project (capture
 * data is never committed). Checks:
 *   - the busiest pid (most snapshots) is chosen
 *   - stacks aggregate and symbolise with the selected version's bundle
 *   - on the default reference build the monotonic journal-slice-compress
 *     leak stack is detected and symbolised
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
global.window = global;                 // so the symbol bundle can attach
const engine = require(path.join(ROOT, 'js', 'engine.js'));

function loadSymbols(version) {
  const f = path.join(ROOT, 'data', 'symbols', version + '.js');
  require(f);
  const bundle = global.SHA_SYMBOLS[version];
  return engine.buildSymbolTable(bundle);
}

function findCapture() {
  const up = path.resolve(ROOT, '..');
  let fallback = null;
  for (const n of fs.readdirSync(up)) {
    const h = path.join(up, n, 'heap');
    if (!fs.existsSync(h) || !fs.statSync(h).isDirectory()) continue;
    if (/heap_data/i.test(n)) return h;
    if (!fallback) fallback = h;
  }
  return fallback;
}

async function main() {
  const heapdir = process.argv[2] || findCapture();
  if (!heapdir) {
    console.log('  (skip engine test — no local heap capture found next to the project; data is never committed)');
    process.exit(0);
  }
  const version = process.argv[3] || '10.4.0';
  const pid = process.argv[4] ? +process.argv[4] : null;

  const symbols = loadSymbols(version);
  console.log('symbols:', version, symbols.vals.length, 'functions');

  const names = fs.readdirSync(heapdir).filter(n => n.endsWith('.heap'));
  const files = names.map(n => ({ name: n, size: fs.statSync(path.join(heapdir, n)).size }));

  const readFile = p => fs.promises.readFile(path.join(heapdir, p), 'utf8');
  const readHead = (p, n) => new Promise((res, rej) => {
    const fh = fs.open(path.join(heapdir, p), 'r', (e, fd) => {
      if (e) return rej(e);
      const buf = Buffer.alloc(n);
      fs.read(fd, buf, 0, n, 0, (e2, br) => {
        fs.close(fd, () => {});
        if (e2) return rej(e2);
        res(buf.slice(0, br).toString('utf8'));
      });
    });
  });

  const t0 = Date.now();
  const res = await engine.analyze({
    files, readText: readFile, readHead, symbols,
    pid, stride: 40, topN: 8,
    onProgress: ({ phase, done, total }) => {
      if (done === total || done % 100 === 0) process.stderr.write(`\r  ${phase} ${done}/${total}   `);
    },
  });
  process.stderr.write('\n');
  const secs = ((Date.now() - t0) / 1000).toFixed(1);

  console.log('\n== manifest ==');
  console.log(res.manifest);
  console.log('\n== totals ==');
  console.log(`first=${(res.totals.first / 1e6).toFixed(1)}MB  peak=${(res.totals.peak / 1e9).toFixed(2)}GB ` +
    `last=${(res.totals.last / 1e9).toFixed(2)}GB  peakSeq=${res.totals.peakSeq}  snapshots=${res.manifest.snapshots}`);
  console.log(`analysis time: ${secs}s`);

  console.log('\n== top leaking (monotonic) stacks ==');
  let foundJournal = false;
  const toGb = v => (v / 1e9).toFixed(2);
  for (const s of res.stacks) {
    const names = s.frames.map(f => f.fn || `${f.mod}+0x${f.vaddr.toString(16)}`);
    const isJournal = s.frames.some(f => f.fn && f.fn.includes('WritableJournalSliceDirectoryCompressThread'));
    console.log(`  leak=${s.leak} mono=${s.monotonic} reset=${s.resetAfterPeak} ${isJournal ? '[JOURNAL]' : '         '} first=${toGb(s.inuseFirst)}GB last=${toGb(s.inuseLast)}GB peak=${toGb(s.inusePeak)}GB`);
    console.log('     series: ' + s.series.map(p => toGb(p.inuse)).join(' '));
    console.log('     ' + names.slice(0, 12).join('\n     '));
    if (s.leak && names.some(n => n && n.includes('WritableJournalSliceDirectoryCompressThread'))) foundJournal = true;
  }
  console.log('\n== top stacks (peak) ==');
  for (const s of res.stacks.slice(0, 4)) {
    const names = s.frames.map(f => f.fn || `${f.mod}+0x${f.vaddr.toString(16)}`);
    console.log(`  peak=${(s.inusePeak / 1e9).toFixed(2)}GB mono=${s.monotonic}  top: ${names.slice(0, 5).join(' | ')}`);
  }

  console.log('\n== assertions ==');
  const isRef = !process.argv[2] && !process.argv[3] && !process.argv[4]; // default run = reference build
  // expected main pid = the pid with the most snapshots in the filenames
  const pidCount = new Map();
  for (const n of names) { const mm = /^heap_data\.(\d+)\./.exec(n); if (mm) pidCount.set(mm[1], (pidCount.get(mm[1]) || 0) + 1); }
  let expectPid = null, bestCount = 0;
  for (const [p, c] of pidCount) if (c > bestCount) { bestCount = c; expectPid = +p; }
  const checks = [];
  checks.push(['pid detected', Number.isInteger(res.manifest.pid) && res.manifest.pid > 0]);
  checks.push(['main pid = busiest pid in filenames', res.manifest.pid === expectPid]);
  checks.push(['snapshots found', res.manifest.snapshots > 0]);
  checks.push(['peak live heap > 0', res.totals.peak > 0]);
  checks.push(['stacks aggregated', res.stacks.length > 0]);
  checks.push(['frames symbolised', res.stacks.some(s => s.frames.some(f => f.fn))]);
  if (isRef) {
    checks.push(['peak > 1GB', res.totals.peak > 1e9]);
    checks.push(['journal leak stack found', foundJournal]);
  } else {
    console.log('  (non-reference capture: reference assertions skipped)');
  }
  let ok = true;
  for (const [n, v] of checks) { console.log(`  ${v ? 'PASS' : 'FAIL'}  ${n}`); if (!v) ok = false; }
  process.exit(ok ? 0 : 1);
}

main().catch(e => { console.error(e); process.exit(2); });
