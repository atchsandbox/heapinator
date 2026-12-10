/*
 * Validate every baked symbol bundle in data/symbols against
 * data/manifest.js, and sanity-check the symbol tables:
 *   - bundle loads and attaches to window.SHA_SYMBOLS
 *   - count / build match the manifest
 *   - offsets are strictly increasing, hex, demangled names
 *   - the key leak symbol is present
 *   - engine.lookupSymbolAt resolves the known journal-leak offset (10.4.0)
 *
 *   tools/node/bin/node tools/test_bundles.js
 */
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
global.window = global;
const engine = require(path.join(ROOT, 'js', 'engine.js'));

let ok = true;
function check(name, cond, extra) {
  console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? ' — ' + extra : ''}`);
  if (!cond) ok = false;
}

// manifest.js assigns window.SHA_VERSIONS
(0, eval)(fs.readFileSync(path.join(ROOT, 'data', 'manifest.js'), 'utf8'));
const versions = global.SHA_VERSIONS;
check('manifest lists versions', Array.isArray(versions) && versions.length >= 10, versions.length + ' versions');

for (const m of versions) {
  const f = path.join(ROOT, m.file);
  if (!check(`${m.version} bundle file exists`, fs.existsSync(f), m.file)) continue;
  (0, eval)(fs.readFileSync(f, 'utf8'));
  const b = global.SHA_SYMBOLS[m.version];
  check(`${m.version} bundle loads`, !!b);
  if (!b) continue;
  check(`${m.version} count matches manifest`, b.count === m.count, `${b.count} vs ${m.count}`);
  check(`${m.version} build matches manifest`, b.build === m.build, b.build);

  // sym is "off\tName\noff\tName\n..."
  const lines = b.sym.split('\n').filter(Boolean);
  check(`${m.version} sym line count`, lines.length === b.count, `${lines.length} vs ${b.count}`);

  let sorted = true, badFmt = 0, mangled = 0, last = -1;
  for (const l of lines) {
    const i = l.indexOf('\t');
    if (i < 0) { badFmt++; continue; }
    const v = parseInt(l.slice(0, i), 16);
    if (!(v > last)) sorted = false;
    last = v;
    if (l.slice(i + 1).startsWith('_ZN')) mangled++;
  }
  check(`${m.version} offsets strictly increasing`, sorted);
  check(`${m.version} line format (off<TAB>name)`, badFmt === 0, badFmt + ' bad');
  check(`${m.version} names demangled`, mangled < lines.length * 0.01, mangled + ' still mangled');

  check(`${m.version} key leak symbol present`,
    b.sym.includes('WritableJournalSliceDirectoryCompressThread::main'));

  // symbol table builds and binary search works
  const tab = engine.buildSymbolTable(b);
  check(`${m.version} buildSymbolTable`, tab && tab.vals && tab.vals.length === b.count,
    tab && tab.vals ? tab.vals.length + ' vals' : 'null');
}

// known-offset resolution for the 10.4.0 bundle (the offset comes from the bundle itself).
// The journal-leak function WritableJournalSliceDirectoryCompressThread::main()
// lives at 0x23928b0 in the 10.4.0 dynsym (verified against the bundle).
{
  require(path.join(ROOT, 'data', 'symbols', '10.4.0.js'));
  const tab = engine.buildSymbolTable(global.SHA_SYMBOLS['10.4.0']);
  const r = engine.lookupSymbolAt(tab, 0x23928b0);
  check('10.4.0 lookup 0x23928b0 → journal leak fn',
    r && /WritableJournalSliceDirectoryCompressThread::main/.test(r.name), r ? r.name : 'null');
  const r2 = engine.lookupSymbolAt(tab, 0x23928b0 + 0x10);
  check('10.4.0 lookup just past fn start stays inside',
    r2 && /WritableJournalSliceDirectoryCompressThread/.test(r2.name), r2 ? r2.name + ' +0x' + r2.off.toString(16) : 'null');
  const r3 = engine.lookupSymbolAt(tab, 0);
  check('10.4.0 lookup below first symbol → null (expected)', r3 === null || r3 === undefined);
}

console.log(ok ? 'PASS bundles' : 'FAIL bundles');
process.exit(ok ? 0 : 1);