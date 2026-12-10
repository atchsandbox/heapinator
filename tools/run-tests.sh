#!/usr/bin/env bash
# Run the full local test suite.
set -e
cd "$(dirname "$0")/.."
ROOTABS="$(pwd)"
NODE=tools/node/bin/node
mkdir -p tools/out

# --- build tar fixtures from a local capture (subset + long-path GNU/PAX) ---
# capture data stays local (tools/out is git-ignored); fixtures are pid-agnostic
FIX=""
for d in ../*heap*/heap; do
  [ -d "$d" ] || continue
  if ls "$d"/heap_data.*.heap >/dev/null 2>&1; then FIX="$d"; break; fi
done
if [ -n "$FIX" ]; then
  # take a spread of the busiest pid's snapshots (first 6 + last 2, version order)
  BUSY=$(ls "$FIX" | sed -n 's/^heap_data\.\([0-9]*\)\..*\.heap$/\1/p' | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
  rm -rf /tmp/sha_fix; mkdir -p /tmp/sha_fix/heap
  mapfile -t ALL < <(ls "$FIX"/heap_data."$BUSY".*.heap | sort -V)
  N=${#ALL[@]}
  for f in "${ALL[@]:0:6}" "${ALL[@]:N-2:2}"; do cp "$f" /tmp/sha_fix/heap/; done
  (cd /tmp/sha_fix && tar -cf "$ROOTABS/tools/out/subset.tar" heap)

  # long-path fixtures (GNU @LongLink + PAX) under a generic deep name
  LONGNAME="splunk-heap-analyzer-a-very-long-directory-name-to-exercise-gnu-and-pax-longpath-handling-0123456789/heap"
  rm -rf "/tmp/sha_fix_long"; mkdir -p "/tmp/sha_fix_long/$LONGNAME"
  for f in "${ALL[@]:0:3}"; do cp "$f" "/tmp/sha_fix_long/$LONGNAME/"; done
  (cd /tmp/sha_fix_long && tar -cf "$ROOTABS/tools/out/longname.tar" "$LONGNAME" \
     && tar --format=posix -cf "$ROOTABS/tools/out/longpax.tar" "$LONGNAME")

  # compressed fixtures (xz + gzip) for the streaming path
  if command -v xz >/dev/null; then xz -c "$ROOTABS/tools/out/subset.tar" > "$ROOTABS/tools/out/subset.tar.xz"; fi
  if command -v gzip >/dev/null; then gzip -c "$ROOTABS/tools/out/subset.tar" > "$ROOTABS/tools/out/subset.tar.gz"; fi
  echo "fixtures built: subset.tar longname.tar longpax.tar subset.tar.xz subset.tar.gz"
else
  echo "WARNING: no heap capture found; long-name fixtures will be skipped"
fi

echo "=============== pstack parser ==============="
$NODE tools/test_pstack.js
echo "=============== pstack (real pack + baked symbols) ==============="
$NODE tools/test_pstack_real.js
echo "=============== symbol bundles ==============="
$NODE tools/test_bundles.js
echo "=============== tar ingestion =============="
$NODE tools/test_tar.js . 10.4.0
echo "=============== compressed (xz/gzip) ======="
$NODE tools/test_xz.js
echo "=============== engine (real capture) ======"
$NODE tools/test_engine.js 2>/dev/null | tail -8
echo "=============== render (graphs/SVG) ========"
$NODE tools/test_render.js
echo "=============== cancellation ==============="
$NODE tools/test_abort.js
echo "=============== ALL TESTS PASSED ==========="
