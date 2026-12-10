#!/usr/bin/env bash
# Serve the analyzer locally (recommended for multi-GB captures / better streaming).
# Usage: ./serve.sh [port]   ->  open http://localhost:<port>
set -e
cd "$(dirname "$0")"
PORT="${1:-8080}"
echo "Serving Heapinator at http://localhost:${PORT}  (Ctrl+C to stop)"
exec python3 -m http.server "$PORT"
