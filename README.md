# Heapinator 🔥

Analyse Splunk indexer **jemalloc heap dumps** and **pstack / stack-collector packs** and turn
them into a root-cause view — leak stacks, growth charts and flamegraphs — **entirely in the
browser**. No server, no upload, no install for the end user.

Live site: **https://atchsandbox.github.io/heapinator/** (or open `index.html` directly).

> **Bring your own data.** The repo contains no sample/test/capture data of any kind —
> everything you drop in is processed locally in your browser and never leaves your machine.

---

## Quick start

### Just use it
1. Open `index.html` (double-click, or use the hosted site above).
2. Choose the Splunk version of the capture.
3. Drag in a heap `.tar` / `.tar.gz` / `.tar.xz`, or select the extracted `heap/` folder.
4. Click **Analyse**.

> Dragging a `.tar` uses streaming slices (low memory). `.tar.gz` / `.tar.xz` are decompressed
> with a bounded-memory streaming reader. For multi-GB captures, the **extracted folder** or an
> **uncompressed `.tar`** is the lightest option.

### Serve locally (optional, recommended for very large files)
Double-clicking works, but a local web server gives better streaming:

```bash
./serve.sh            # then open http://localhost:8080
```

---

## How it works

Splunk heap dumps produced for `splunkd` are **jemalloc heap profiles** (`heap_v2/524288`),
one file per sampling interval, named `heap_data.<pid>.<seq>.i<n>.heap`. Each file ends
with the process `MAPPED_LIBRARIES` (`/proc/<pid>/maps`).

The tool:
1. streams the capture and reads each snapshot's summary (`t*:` byte totals) → growth curve;
2. picks the busiest `splunkd` pid and fully parses a sample of snapshots;
3. aggregates bytes per allocation stack and flags **monotonically growing** stacks
   (the accumulation is evaluated up to the peak, so a restart/reset at the end of a
   capture does not hide a leak);
4. symbolises addresses with the selected version's baked symbol table
   (`splunkd!+0x…` → demangled function name);
5. renders the growth chart, leak list, top-stack table and an SVG flamegraph.

This is the same method that automatically surfaces leaks such as
`WritableJournalSliceDirectoryCompressThread → WritableZstdStream::write → ZSTD_compressStream2`
straight from a raw capture.

---

## Baking symbol bundles (per Splunk version)

The browser needs to map addresses to names. We bake a **symbol bundle** per version,
extracted from the official `bin/splunkd` (the binary is stripped, but its dynamic
symbol table covers ~110–150k functions, which is enough). Bundles are 16–38 MB and
lazy-loaded when their version is selected.

> Baking the full binary is **not** needed for accuracy — the bundle contains exactly the
> same symbol data. The bake cache keeps the binary locally if you want it.

```bash
# one-time setup (isolated env, inside this folder)
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python pyelftools

# bake (downloads the official tarball, extracts only bin/splunkd, writes the bundle)
.venv/bin/python bake/bake.py bake 10.4.0

# or, if you already have a splunkd binary
.venv/bin/python bake/bake.py import 10.4.0 /path/to/splunkd
.venv/bin/python bake/bake.py symbols 10.4.0

# bake everything in bake/versions.json
.venv/bin/python bake/bake.py all
```

Add versions in `bake/versions.json` (`version`, `build`, optional `url`). The generated
`data/manifest.js` drives the UI dropdown.

### Baked versions

`9.4.0`, `9.4.1`, `9.4.3`, `9.4.9`, `9.4.15`, `10.0.2`, `10.0.10`, `10.2.0`, `10.2.7`,
`10.4.0`, `10.4.1`, `10.4.2` — 12 versions, ≈275 MB total. Each bundle is lazy-loaded
only when its version is selected, and both the heap tab and the pstack tab read this
list. All bundles are validated by `tools/test_bundles.js` (counts, ordering, demangling,
known-symbol spot checks).

The full `splunkd` binaries stay on the baking machine under `bake/cache/<version>/splunkd`
(git-ignored). The site itself only needs the symbol bundles.

---

## Hosting

The app is a plain static site: it runs from `file://` (double-click) or any static host.
This repo is published with **GitHub Pages serving the repository root** (the app files —
`index.html`, `css/`, `js/`, `data/` — live at the root; `bake/` and `tools/` are
development-only and are simply not linked).

- Repo: https://github.com/atchsandbox/heapinator
- Site: https://atchsandbox.github.io/heapinator/
- To deploy changes: commit + push to `main` — Pages rebuilds automatically.
- Any static host works too (`rsync`, S3, nginx…); nothing is GitHub-specific.

---

## Testing

```bash
tools/run-tests.sh        # full local suite
```

The suite covers: parser formats (pstack/gdb/jstack/folded/**Splunk stack-collector**),
`.tar` / `.tar.gz` / `.tar.xz` ingestion (streaming + GNU/PAX long names), the heap engine
against a real capture, headless SVG rendering, cooperative cancellation, symbol-bundle
validation, and a real 10.0.2 stack pack end-to-end (xz stream → parse → baked-bundle
symbolisation → flamegraph).

**No test data is committed.** Data-dependent tests discover captures/packs in the
directory *above* the repo (or via an explicit path argument) and **skip gracefully** when
nothing is present — e.g.:

```bash
tools/node/bin/node tools/test_engine.js /path/to/heap-dir 10.4.0
tools/node/bin/node tools/test_pstack_real.js        # uses a local "…Pstack data…" folder
```

`tools/node/` is a local Node.js used only by the test harness (git-ignored); the shipped
tool needs no Node.

---

## pstack / flamegraph tab

Renders a flamegraph from:
- **Splunk stack-collector output** — `stack-*.out` / `proc-stack-*.out` files with the
  `PID … - process` / `TID <n>:` / `#0 0xADDR symbol` format and the module memory map;
- `pstack` / `gdb` / `jstack` output;
- folded stacks (`main;worker;recv 12`).

You can select individual files, a **folder**, or the whole **`.tar` / `.tar.gz` /
`.tar.xz`** archive (the archive is decoded and every stack file inside is parsed).
Choose the matching **Splunk version** in the tab — it is used to symbolise `splunkd`
frames; the version is auto-detected from the file/folder name when possible. Frames the
baked table cannot resolve fall back to the names already printed in the dump.

---

## Limitations

- Everything runs offline; the only network use is lazy-loading a symbol bundle from the
  same origin (or none at all when opened from `file://`… in that case the bundles are
  loaded from disk next to the page).
- Version must match the capture; if a version isn't baked, the dump's own (mangled)
  symbol names are shown instead.
- `splunkd` is stripped: only dynamic symbols (~110–150k) are available, so a minority of
  internal frames stay as offsets. The UI never guesses — unresolved frames fall back to
  the names printed in the dump.

---

## Layout

```
heapinator/
  index.html  css/app.css        the app (GitHub Pages serves the repo root)
  js/{engine,charts,flamegraph,pstack,ui}.js   js/vendor/xz-decompress.min.js
  data/manifest.js  data/symbols/<version>.js   baked symbol bundles (lazy-loaded)
  PLAN.md                 design + decisions + publish runbook
  bake/
    bake.py               fetch / extract / symbolise / bundle
    versions.json         versions to bake
    cache/<version>/splunkd   local binaries (git-ignored, never published)
  tools/
    node/                 local Node for tests (git-ignored)
    run-tests.sh + test_*.js
  serve.sh                serve the app locally
```