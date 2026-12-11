# Heapinator

Analyze Splunk indexer heap dumps and pstack files for memory leaks, directly in your browser.

**Live site:** https://atchsandbox.github.io/heapinator/

## Your data stays with you

- All processing happens locally, inside this web page, in your browser.
- The data you load is kept in memory for this session only.
- Nothing is uploaded, saved, or shared. Closing or reloading the page clears everything.

## Requirements

A recent Chrome, Edge, or Firefox browser. Nothing to install, no account, no plugins.

## Analyze a heap dump (find the memory leak)

1. Open the site and stay on the **Heap dumps** tab.
2. Select the Splunk version that produced the capture (supported versions are listed below).
3. Add the capture: drag in a heap `.tar`, `.tar.gz`, or `.tar.xz` archive, the extracted
   `heap` folder, or individual `heap_data.*.heap` files. Compression is detected
   automatically, even if the file extension is wrong.
4. Click **Analyze**. A progress bar shows the stages; **Stop** cancels at any time.
5. Read the results:
   - **Memory growth**: live heap over time, with the leak stack tracked on the same chart.
   - **Leak candidates**: stacks that grew continuously and were never released.
     These are your prime suspects.
   - **Top allocation stacks**: the largest holders of memory at peak, each with its full
     call stack and function names.
   - **Flamegraph**: who is holding memory at peak. Click a frame to zoom into it
     (with a **Reset Zoom** button), hover for full details, or use the **Search** box /
     the search field to highlight matching frames by regexp.
6. Optional: export the results as JSON, the charts as SVG, or the flamegraph as an
   interactive SVG — exported flamegraphs keep click-to-zoom, Reset Zoom, search and
   hover details when opened in a browser, exactly like Brendan Gregg's flamegraph.pl
   output.

**Tips**

- The Splunk version must match the capture. If it does not, addresses are shown as raw
  offsets instead of function names.
- For multi-gigabyte captures, the extracted folder or an uncompressed `.tar` is fastest.
  Compressed archives are decoded on the fly and take longer.
- If the capture contains several processes, pick the indexer process from the **Process**
  dropdown. The busiest process is selected by default.

## Render a pstack flamegraph

1. Switch to the **pstack flamegraphs** tab.
2. Select the matching Splunk version. It is detected automatically from the file or
   folder name when possible.
3. Provide the stacks in any of these forms:
   - Splunk stack-collector output (`stack-*.out` files);
   - `pstack`, `gdb`, or `jstack` output;
   - folded stacks (`frame;a;frame 12`);
   - plain text pasted into the box.
   You can select individual files, a whole folder, or the entire `.tar` / `.tar.gz` /
   `.tar.xz` archive.
4. Click **Render flamegraph**. Click frames to zoom into them, hover for details, use
   **Reset Zoom** / **Search** at the top, and export as an interactive SVG.

## Supported Splunk versions

9.4.0, 9.4.1, 9.4.3, 9.4.9, 9.4.15, 10.0.2, 10.0.10, 10.2.0, 10.2.7, 10.4.0, 10.4.1, 10.4.2

Symbol data for these versions is built into the site and loaded on demand when you select
a version.

## How it works

Splunk's heap diagnostics write jemalloc heap profiles: one small file per sampling
interval, each recording every live allocation with its call stack, plus the process
memory map. Heapinator reads these profiles, totals memory over time to build the growth
curve, groups allocations by call stack, and flags stacks whose size only ever grows.
Those are leaks.

To turn addresses into function names, Heapinator uses a symbol table baked in for the
selected Splunk version, extracted from the official Splunk binaries. That is why names
appear even when the dumps contain only raw addresses. The flamegraph is drawn from the
allocation stacks that are live at peak.

The pstack tab parses the thread stacks printed by Splunk's stack collector (or by
pstack, gdb, jstack) and renders them as a flamegraph the same way.

## Known limits

- Splunk binaries are stripped, so a small number of internal frames can remain as raw
  offsets. The tool never guesses a name.
- Very large captures take time to analyze. Use uncompressed formats where possible.

## Maintainers

Design decisions, symbol baking, testing, and publishing are documented in
[PLAN.md](PLAN.md).