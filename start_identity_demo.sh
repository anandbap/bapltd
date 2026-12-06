#!/usr/bin/env bash
# See that every agent gets its own identity, and that one agent cannot use another's grant.
# Builds a throwaway control plane, gateway and identity service on 127.0.0.1, runs the attack matrix
# (about 40 checks, most of them attacks that must fail), then leaves everything running and prints
# what to type into two or three terminals to try it yourself. Nothing touches your real BAP state.
#
#   ./start_identity_demo.sh             run the matrix, then leave the servers up for you to try
#   ./start_identity_demo.sh --no-wait   run the matrix only and exit (also: --strict to fail on any gap)
#   ./start_identity_demo.sh --verbose   show full evidence for every row
#
# Needs Python 3 + `pip install cryptography`, and Go (or --bin-dir DIR).
# Note: on Linux the process-binding code is built but has not been tested on a real Linux host yet.
set -euo pipefail
cd "$(dirname "$0")"
PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Python 3 is required but was not found on PATH." >&2
  exit 1
fi
if ! "$PY" -c "import cryptography" 2>/dev/null; then
  echo "Missing dependency. Run:  $PY -m pip install cryptography" >&2
  exit 1
fi
args=()
wait=1
for a in "$@"; do
  if [ "$a" = "--no-wait" ]; then wait=0; else args+=("$a"); fi
done
if [ "$wait" = 1 ]; then args+=("--keep-running"); fi
exec "$PY" scripts/identity_demo.py "${args[@]}"
