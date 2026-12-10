/*
 * Real-world pstack validation: runs the *browser's* pipeline against the
 * real Example Pstack data (Splunk stack-collector pack, 10.0.2):
 *
 *   .tar.xz  →  xz-decompress stream  →  engine.scanTarStream
 *            →  SHAPstack.parse (splunk format, module map)
 *            →  symbolisation with the baked 10.0.2 symbol bundle
 *            →  aggregated stacks  →  flamegraph SVG
 *
 * Assertions:
 *   - archive is detected + scanned, stack files found
 *   - splunk format detected; module map has splunkd + /appl/splunk/bin/splunkd
 *   - frames with NO printed symbol are resolved from the baked bundle
 *     (proves the "splunk code is baked into the system" requirement)
 *   - aggregated stacks render to a non-trivial flamegraph SVG
 *
 *   tools/node/bin/node tools/test_pstack_real.js [limitFiles]
 */
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');

// ---- minimal DOM shim (same approach as test_render.js) --------------------
function makeEl(tag) {
  return {
    tag, attrs: {}, children: [], _text: '', style: {}, clientWidth: 1000,
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener() {},
    set textContent(v) { this._text = v; },
    get textContent() { return this._text; },
    set innerHTML(v) { this.children = []; },
    get innerHTML() { return ''; },
  };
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
require(path.join(ROOT, 'js', 'flamegraph.js'));
const P = require(path.join(ROOT, 'js', 'pstack.js'));
const XZ = require(path.join(ROOT, 'js', 'vendor', 'xz-decompress.min.js'));

let ok = true;
function check(name, cond, extra) {
  console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? ' — ' + extra : ''}`);
  if (!cond) ok = false;
}

function findRealPstack() {
  const up = path.resolve(ROOT, '..');
  const dir = path.join(up, 'Example Pstack data');
  if (!fs.existsSync(dir)) return null;
  const pack = fs.readdirSync(dir).find(n => /10\.0\.2/.test(n) && fs.statSync(path.join(dir, n)).isDirectory());
  if (!pack) return null;
  const xz = fs.readdirSync(dir).find(n => /10\.0\.2.*\.tar\.xz$/i.test(n));
  return { dir: path.join(dir, pack), xz: xz ? path.join(dir, xz) : null };
}

async function main() {
  const real = findRealPstack();
  if (!real) { console.log('  (skip — "Example Pstack data" not found next to the project)'); process.exit(0); }
  const limit = process.argv[2] ? +process.argv[2] : Infinity;
  console.log('pack:', path.basename(real.dir));

  // --- version auto-detection (ui.js picks the version from the pack name) ---
  check('version detectable from pack name', /10\.0\.2/.test(path.basename(real.dir)));
  require(path.join(ROOT, 'data', 'symbols', '10.0.2.js'));
  const tab = engine.buildSymbolTable(global.SHA_SYMBOLS['10.0.2']);
  check('10.0.2 symbol bundle loads', tab && tab.vals.length > 100000, tab.vals.length + ' functions');

  // --- symbolisation hook, identical to js/ui.js runPstack() -----------
  let splunkdFrames = 0, resolved = 0;
  const symbolize = (addr, mod) => {
    const p = mod.path || mod.name || '';
    if (/(^|\/)splunkd$/.test(p)) {
      splunkdFrames++;
      const r = engine.lookupSymbolAt(tab, addr - mod.start);
      if (r && r.off < 0x100000 && !/^(_init|_fini|_start)$/.test(r.name)) {
        resolved++;
        return r.off ? r.name + ' +0x' + r.off.toString(16) : r.name;
      }
    }
    return null; // fall back to the name printed in the dump
  };

  const agg = new Map();
  const add = (text) => {
    if (!text || !text.trim()) return 0;
    const r = P.parse(text, { symbolize });
    for (const s of r.stacks) { const k = s.frames.join(';'); agg.set(k, (agg.get(k) || 0) + s.value); }
    return r.format;
  };

  // --- single extracted file first (folder path) -----------------------------
  const stackDir = fs.readdirSync(real.dir).map(n => path.join(real.dir, n))
    .find(p => fs.statSync(p).isDirectory());
  const outFiles = fs.readdirSync(stackDir).filter(n => /^stack-.*\.out$/.test(n))
    .map(n => path.join(stackDir, n));
  check('extracted pack has stack-*.out files', outFiles.length > 100, outFiles.length + ' files');

  // count frames that carry NO printed symbol (these need the baked bundle)
  let unnamed = 0, sampleRead = 0;
  for (const f of outFiles.slice(0, 50)) {
    const t = fs.readFileSync(f, 'utf8');
    if (!t.trim()) continue;
    sampleRead++;
    unnamed += (t.match(/^#\d+\s+0x[0-9a-f]+\s*$/gm) || []).length;
  }
  console.log(`  sample of ${sampleRead} files: ${unnamed} frames have no printed symbol`);
  check('dump contains symbol-less splunkd frames (bundle needed)', unnamed > 0, unnamed + ' frames');

  let parsedFiles = 0;
  const formats = new Set();
  for (const f of outFiles.slice(0, Math.min(outFiles.length, 100))) {
    const t = fs.readFileSync(f, 'utf8');
    if (!t.trim()) continue;
    const fmt = add(t);
    if (fmt && fmt !== 'unknown') formats.add(fmt);
    parsedFiles++;
  }
  check('stack files parse as splunk format', formats.has('splunk'), [...formats].join(','));
  check('files parsed (folder path)', parsedFiles > 50, parsedFiles);

  // --- full archive path (.tar.xz), same streaming stack as the browser -----
  let archiveEntries = 0;
  if (real.xz) {
    const buf = fs.readFileSync(real.xz);
    check('archive is xz', engine.isXz(new Uint8Array(buf.slice(0, 6))));
    const stream = () => new XZ.XzReadableStream(new Blob([buf]).stream());
    await engine.scanTarStream(stream(), (name, size) => {
      if (!size) return null;
      const parts = [];
      return {
        write: c => parts.push(c),
        end: () => { archiveEntries++; add(new TextDecoder().decode(engine.concatBytes(parts))); },
      };
    }, name => /\.(out|txt|log|stack|stacks|folded|dump)$/i.test(path.basename(name)) || /stack|pstack/i.test(name),
      null);
    check('archive scanned, entries handed to parser', archiveEntries > 100, archiveEntries + ' text entries');
  } else {
    console.log('  (no .tar.xz next to the extracted pack — archive path skipped)');
  }

  // --- aggregation + symbolisation evidence ----------------------------------
  const stacks = [...agg.entries()].map(([k, v]) => ({ frames: k.split(';'), value: v }))
    .sort((a, b) => b.value - a.value);
  const total = stacks.reduce((n, s) => n + s.value, 0);
  const allLabels = new Set();
  for (const s of stacks) for (const f of s.frames) allLabels.add(f);
  const demangled = [...allLabels].filter(l => /::/.test(l) && !l.startsWith('_ZN'));
  check('aggregated stacks', stacks.length > 10, stacks.length + ' unique, ' + total + ' samples');
  check('bundle resolved splunkd frames', resolved > 0 && splunkdFrames > 0,
    `${resolved}/${splunkdFrames} splunkd frames resolved from baked 10.0.2 bundle`);
  check('demangled C++ names present in output', demangled.length > 0,
    demangled.length + ' demangled names, e.g. ' + demangled.slice(0, 2).join(' | ').slice(0, 120));

  // --- flamegraph render ------------------------------------------------------
  const outdir = path.join(__dirname, 'out');
  fs.mkdirSync(outdir, { recursive: true });
  const el = makeEl('div');
  global.SHAFlame.render(el, stacks, {});
  const svg = serialize(el.children[0] || el);
  const rects = (svg.match(/<rect/g) || []).length;
  fs.writeFileSync(path.join(outdir, 'pstack_real_flame.svg'), svg);
  check('flamegraph rendered', rects > 50, rects + ' rects, ' + svg.length + ' bytes → tools/out/pstack_real_flame.svg');

  console.log(ok ? 'PASS pstack-real' : 'FAIL pstack-real');
  process.exit(ok ? 0 : 1);
}
main().catch(e => { console.error(e); process.exit(2); });