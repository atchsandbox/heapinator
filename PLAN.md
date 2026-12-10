# Splunk Heap Analyzer — PLAN

> **Audience:** this file is the maintainer/developer document (design, baking, testing,
> publishing). `README.md` is the end-user guide and must stay free of implementation
> and case details.

A **purely local, zero-install** tool to analyse Splunk indexer heap dumps and turn them
into a human-readable root-cause view (leak stack, growth charts, flamegraphs).

Target experience: **double-click `index.html` (repo root) → pick Splunk version → drop a heap
`.tar`/`.tar.gz`/`.tar.xz` (or a folder of `.heap` files) → click Analyse → get results
in the browser.** Nothing installed by the end user, no server, no internet. The app files
live at the repository root so GitHub Pages can serve them directly.

---

## 1. Goals

1. Parse Splunk **jemalloc heap profiles** (`heap_v2/524288`, `heap_data.<pid>.<seq>.i<n>.heap`)
   entirely client-side.
2. **Symbolise** addresses offline using Splunk binaries/symbol data **baked into the site**
   (versions 9.4.x → latest 10.x), selected in the UI.
3. Identify and rank:
   - total live-heap growth,
   - the **monotonically growing (leaking) allocation stacks**,
   - the largest transient consumers.
4. Visualise in-browser (SVG, replacing the matplotlib PNGs from the manual analysis):
   growth curve, stack breakdown, top-stack table, **flamegraph** of live allocations.
5. Package as a static site that can be hosted (GitHub Pages) or opened directly
   (`file://`), for team testing.

## 2. Non-goals / later phases

- **pstack → flamegraph** mode (second tab). Brendan Gregg `flamegraph.pl` bundle is
  Perl; instead we render folded stacks to SVG directly in JS. *Waiting on example
  pstacks from the user.*
- `.tar.xz` streaming may move to phase 2 (native browser streams support gzip, not xz).
- Multi-file "compare two captures" mode, PDF export, case attachment export.

---

## 3. Key constraints & decisions

| Constraint | Decision |
|---|---|
| Must work by double-clicking `index.html` (`file://`) | **Static site, classic `<script src>` only** (module scripts, `fetch()`, and Web Workers are blocked on `file://`). Data is baked as `.js` files that assign globals. |
| Heap data can be 8–12 GB | **Bounded-memory streaming**: stream tar entries; for each `.heap` file read only what's needed, never retain the whole file. Two passes. |
| Browser must not freeze | Incremental async loop with progress + yielding to the event loop (no workers needed). |
| Symbol data must be offline | Bake a **compact symbol bundle per version** (extracted from `bin/splunkd`), lazy-loaded on version select. |

### Symbol baking: symbols vs full binaries (important)

Baking **full `splunkd` binaries** for every version (≈140 MB each, ~20 versions ≈ 2.8 GB+)
is not hostable on GitHub Pages (1 GB repo soft limit) and pointless for the app — only
the symbol table is used.

**Decision:** bake the **derived symbol table** per version (this *is* the useful content
of the binary: `value → demangled function name`). The bake script can *optionally* keep
the full `splunkd` binaries locally (`--keep-binary`) for offline ELF inspection, but the
hosted site ships compact symbol bundles (~a few MB per version, lazy-loaded).

Everything the "bake the binary" requirement enables — resolving
`splunkd!+0x23928b0 → WritableJournalSliceDirectoryCompressThread::main()` — is produced
this way, with ~1/50th the size. (Offsets verified against the baked dynsym by
`tools/test_bundles.js`; note 0x668d8de — an early note in this plan — actually lands inside
`ZSTD_referenceExternalSequences`, not the journal function.)

---

## 4. Architecture

```
browser (file:// or hosted — repo root IS the site)
  index.html
   ├─ js/engine.js      heap profile + tar parsing, analysis (pure, Node-testable)
   ├─ js/flamegraph.js  stack trie -> SVG flamegraph
   ├─ js/charts.js      growth/trend SVG charts
   ├─ js/ui.js          wiring: upload, version select, progress, render
   └─ data/
        manifest.js            list of baked versions
        symbols/<version>.js   window.SHA_SYMBOLS["<version>"] = {...}

bake/  (run once per version, offline, Python + uv)
  bake.py            download tarball -> extract bin/splunkd -> .dynsym -> demangle -> data/*.js
  versions.json      version -> build hash -> url
```

### Analysis pipeline (engine.js)

1. **Ingest** files (`File`/`Blob`): folder, multi-select, `.tar`, `.tar.gz`, `.tar.xz`.
2. **Discover** pids + snapshot sequence from filenames `heap_data.<pid>.<seq>.i<n>.heap`.
3. **Pass 1 (cheap):** read only the header/summary of each snapshot → growth curve per pid
   (`t*: samples: bytes [cum...]`).
4. Choose the **main indexer pid** (most snapshots) and the **peak** snapshot.
5. **Pass 2:** fully parse a strided subset + the peak snapshot → aggregate stacks.
6. **Map:** parse the trailing `MAPPED_LIBRARIES:` section → module ranges + main-exe base.
7. **Symbolise** with the selected version's bundle (nearest preceding `STT_FUNC`,
   demangled). Addresses outside the main exe are attributed to libs by offset.
8. **Classify:** per stack, compute first/peak/last in-use; flag stacks that are
   **monotonic (non-decreasing)** = leak candidates; keep transient tops separately.
9. **Emit** a results model consumed by charts + flamegraph + tables.

### Output model (per capture)

```jsonc
{
  "manifest": { "pid": 4242, "snapshots": 1419, "version": "10.4.0",
                "exe": "/opt/splunk/bin/splunkd", "exe_base": "0x558a6209b000",
                "lh_interval": 524288 },
  "growth":   [ { "seq": 0, "inuse": 47613728, "cum": 16903962184 }, ... ],
  "stacks":   [ { "key": [...], "inuse_first":0, "inuse_last":1646264320,
                  "inuse_peak":1646264320, "samples":157, "monotonic":true,
                  "frames":[{"mod":"splunkd","off":"0x23928b0","fn":"…"}, ...] } ],
  "totals":   { "first": 47613728, "peak": 8415960136 }
}
```
*(illustrative values only — no capture data is stored in this repo)*

---

## 5. UI / UX

Single page, two tabs:

**Tab 1 — Heap dumps** (this phase)
- Splunk version dropdown (from `data/manifest.js`), build hash shown.
- Drop zone: `.tar` / `.tar.gz` / `.tar.xz` / folder / multiple `.heap`.
- Optional: "pid" selector (defaults to busiest), "snapshot stride", "top N".
- **Analyse** → progress bar → results:
  - summary cards (version, pid, snapshots, live heap first→peak, leak stacks found);
  - **growth chart** (SVG line: total live heap, plus tracked leak stack);
  - **stack breakdown** chart (trend of top stacks);
  - **top stacks** table (expandable frames, symbols, bytes) with a ⚠ badge on
    monotonic/leak stacks;
  - **flamegraph** of live allocations (click to zoom);
  - export buttons (PNG/SVG, JSON).
- Version mismatch warning if the pid's build isn't the selected one.

**Tab 2 — pstack flamegraphs** (phase 2, hook in place)
- Upload pstacks text; parse thread stacks; render SVG flamegraph; export.

---

## 6. Version coverage

`bake/versions.json` maps version → build → URL. Prefer the exact builds seen in the field:

| Version | Build | URL pattern |
|---|---|---|
| 9.4.1 | e3bdab203ac8 | `…/9.4.1/linux/splunk-9.4.1-e3bdab203ac8-linux-amd64.tgz` |
| 9.4.3 | 237ebbd22314 | … |
| 10.0.2 | e2d18b4767e9 | … |
| 10.2.0 | d749cb17ea65 | … |
| 10.4.0 | f798d4d49089 | … (already downloaded) |
| 10.4.x | (latest) | resolve from Splunk release index |

The bake step is idempotent and additive: run it per version and commit the generated
`data/symbols/<version>.js` + manifest entry.

**Baking commands (maintainer machine):**

```bash
# one-time setup (isolated env, repo root)
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python pyelftools

# bake one version (downloads the official tarball, extracts only bin/splunkd,
# writes data/symbols/<version>.js and updates data/manifest.js)
.venv/bin/python bake/bake.py bake <version>

# or from an existing splunkd binary
.venv/bin/python bake/bake.py import <version> /path/to/splunkd
.venv/bin/python bake/bake.py symbols <version>

# bake everything listed in bake/versions.json
.venv/bin/python bake/bake.py all
```

The full `splunkd` binaries stay under `bake/cache/<version>/` (git-ignored); only the
compact bundles (~16–38 MB each) are committed and served.

---

## 7. Testing

All tests live in `tools/` (run `tools/run-tests.sh`; Node is vendored under `tools/node/`,
git-ignored — the shipped tool needs no Node). **No test data is committed:** data-dependent
tests discover a heap capture / stack pack in the directory above the repo (or take an
explicit path argument) and **skip gracefully** when nothing is present.

- `test_bundles.js` — validates every baked bundle: loads, manifest count/build match,
  strictly increasing offsets, demangled names, key leak symbol present, known-offset
  lookup (10.4.0 `0x23928b0` → `WritableJournalSliceDirectoryCompressThread::main()`).
- `test_pstack.js` — synthetic inlined fixtures for pstack/gdb/jstack/folded and the
  Splunk stack-collector format + symbolise hook.
- `test_pstack_real.js` — real stack-collector pack end-to-end: `.tar.xz` → xz stream →
  `scanTarStream` → parse → baked-bundle symbolisation → aggregated flamegraph SVG.
- `test_tar.js` / `test_xz.js` — `.tar` streaming index, gunzip+parseTar, GNU/PAX long
  names, xz + gzip compressed ingestion.
- `test_engine.js` — heap engine vs a real local capture: busiest-pid selection, snapshot
  discovery, symbolisation, monotonic-leak detection (+ reference-build assertions:
  multi-GB peak, journal leak stack found).
- `test_render.js` — headless DOM shim renders growth + flamegraph SVGs from a real model.
- `test_abort.js` — cooperative cancellation stops mid-analysis promptly.
- Manual: open `index.html`, upload a capture, eyeball charts.

---

## 8. Folder layout

```
heapinator/
  PLAN.md  README.md  serve.sh
  .venv/                        isolated Python (uv) for bake tooling (git-ignored)
  index.html  css/app.css       the app — repo root IS the Pages site
  js/{engine,flamegraph,charts,ui,pstack}.js  js/vendor/xz-decompress.min.js
  data/manifest.js  data/symbols/*.js          baked symbol bundles (lazy-loaded)
  bake/
    bake.py  versions.json  requirements.txt
    cache/<version>/splunkd     local binaries (git-ignored, never published)
  tools/
    node/                       local Node for tests (git-ignored)
    run-tests.sh  test_{bundles,pstack,pstack_real,tar,xz,engine,render,abort}.js
```

---

## 9. Milestones

1. ✅ **M1** scaffold + plan.
2. ✅ **M2** `engine.js` (tar + gzip + jemalloc parse + leak analysis); Node test on a real
   local capture reproduces the Python reference analysis (busiest pid, multi-GB peak,
   journal leak stack symbolised correctly).
3. ✅ **M3** bake 10.4.0 symbol bundle (122,839 functions); symbolisation verified against
   the known leak stack; more versions baking (9.4.x → 10.4.x).
4. ✅ **M4** UI (upload/version select/progress/summary), growth chart, stack tables,
   SVG flamegraph; headless render test produces valid SVGs.
5. ✅ **M5** static site + README + `.gitignore` + launcher; symbol bundles lazy-loaded.
6. ✅ **M6** pstack/jstack/folded parser + flamegraph tab (works without examples; refine
   with real pstacks when provided).
7. ✅ **M7** (2026-12-10) accuracy verification pass — details in §11. Full suite green:
   real 10.4.0 heap capture (multi-GB peak, journal leak found, symbolised), real 9.4.0
   capture (symbolised via its own bundle), real 10.0.2 pstack pack end-to-end
   (tar.xz → parse → baked-bundle symbolisation → flamegraph), all 12 symbol bundles
   validated, tar/gzip/xz/PAX ingestion, cancellation, headless render.
8. ✅ **M8** (2026-12-10) published: repo `atchsandbox/heapinator` (public), GitHub Pages
   serving `main`/root → https://atchsandbox.github.io/heapinator/ — runbook in §12.

## 10. Risks

- ~~**.tar.xz** needs an in-browser xz decoder~~ → **done**: vendored
  `js/vendor/xz-decompress.min.js` (WASM) + streaming tar scan; covered by `test_xz.js`
  and `test_pstack_real.js`.
- **Very large uploads** → mitigated by streaming + bounded retention.
- **Version not baked / build mismatch** → offset names will be wrong; UI warns and shows
  raw offsets instead of misleading names.
- **GitHub Pages limits** → ship symbols, not binaries; lazy-load per version.
  Repo ≈275 MB (largest file 38 MB < 100 MB limit). If the bundle set ever outgrows the
  soft limit, split `data/symbols/` into a release asset or separate repo and point
  `manifest.js` at absolute URLs.

---

## 11. Accuracy verification (2026-12-10, M7)

Everything below was re-verified end-to-end; `tools/run-tests.sh` is fully green.

**What was validated against real (local, never-committed) data**
- Heap engine vs a 10.4.0 indexer capture (~2.5k snapshot files): busiest-pid selection,
  growth curve, peak live heap (>6 GB class), monotonic-leak detection, and the leak stack
  symbolising to `WritableJournalSliceDirectoryCompressThread::main()` via the baked bundle.
- Heap engine vs a 9.4.0 capture (second pid present): correct busiest pid, 9.4.0 bundle
  symbolisation, sane totals.
- Real 10.0.2 stack-collector pack (500 `stack-*.out` files, 223 MB, also as `.tar.xz`):
  xz stream → `scanTarStream` (2184 text entries) → splunk-format parse → symbolisation
  with the baked 10.0.2 bundle (~200k splunkd frames resolved, 863 demangled C++ names)
  → aggregated flamegraph (123,973 samples, 650 unique stacks) → SVG.
- All 12 symbol bundles: load, manifest count/build match, strictly increasing offsets,
  demangled names, key leak symbol present, binary-search lookups.
- Ingestion paths: uncompressed `.tar` (streaming slices), `.tar.gz`, `.tar.xz`, GNU
  `@LongLink` + PAX long names, empty/truncated files, multi-pid captures.
- Headless render (growth + flamegraph SVGs) and cooperative cancellation (~14 ms abort).

**Corrections made during the pass**
- The old plan note `splunkd!+0x668d8de → WritableJournalSliceDirectoryCompressThread::main`
  was **wrong**: `0x668d8de` lies inside `ZSTD_referenceExternalSequences` in the 10.4.0
  dynsym. The journal function is at **`0x23928b0`** (now asserted by `test_bundles.js`).
  Engine assertions were already name-based, so analysis results were never affected.
- Stale hardcoded capture paths/regexes in the test scripts → generic discovery + graceful
  skip when no local data is present.
- **Data policy (public repo):** no case/customer identifiers, no capture data, no test
  data files in the repo. `tools/sample.pstack` deleted (parser fixtures are synthetic and
  inlined in `test_pstack.js`); the pstack tab's "Load example" button and its synthetic
  sample were removed — the site is for users' own real data only.

---

## 12. GitHub publish runbook (M8)

**Auth:** `gh` CLI (`~/.local/bin/gh`), logged in as **atchsandbox** via device flow;
token stored in the system keyring with `repo` scope. Check: `gh auth status`.
If expired: `gh auth login --hostname github.com --git-protocol https --web`.

**One-time publish (done 2026-12-10):**
```bash
gh repo create atchsandbox/heapinator --public --source . --remote origin --push
gh api repos/atchsandbox/heapinator/pages \
  -f source[branch]=main -f source[path]=/        # Pages serves the repo root
# → https://atchsandbox.github.io/heapinator/
```

**Ongoing deploys:** `git add -A && git commit -m "…" && git push` — Pages rebuilds
automatically (~1 min). Verify: `gh api repos/atchsandbox/heapinator/pages` and the URL above.

**Rules for this repo (public):**
- Never commit capture/pstack/test data or case/customer identifiers. Data-dependent
  tests discover data in the parent directory and skip when absent.
- `bake/cache/`, `tools/node/`, `tools/out/`, `.venv/` stay git-ignored.
- `data/symbols/*.js` bundles ARE committed (they are the hosted payload).
- App files live at the repo root because GitHub Pages only serves `/` or `/docs`.
