#!/usr/bin/env bash
# Local sandbox demo of standards-based BAP grants (ADR-012).
# Builds a throwaway control plane + gateway, then walks through discovery, issuance,
# acceptance, refusals and revocation. Nothing touches your real BAP state.
#
#   ./start_grant_demo.sh                  run the narrated walk-through
#   ./start_grant_demo.sh --pause          wait for Enter before each step
#   ./start_grant_demo.sh --keep-running   leave the servers up afterwards
# Needs Python 3 + `pip install cryptography`, and Go (or --bin-dir DIR).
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
exec "$PY" scripts/grant_demo.py "$@"
