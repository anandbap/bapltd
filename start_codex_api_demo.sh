#!/bin/sh
# BAP protecting an ordinary API from a config file, with a real Codex agent, on 127.0.0.1.
# Writes localonly-api-demo-report.txt.
#
#   sh start_codex_api_demo.sh              run with Codex CLI (run `codex login` once first)
#   sh start_codex_api_demo.sh --ui         drive Codex yourself from a second terminal
#   sh start_codex_api_demo.sh --no-codex   same run with a scripted agent, no model needed
#
# Needs Python 3 with the `cryptography` package, and Go.
set -e
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Python 3 is required and was not found on PATH."; exit 1; }
command -v go >/dev/null || { echo "Go is required and was not found on PATH."; exit 1; }
python3 -c "import cryptography" 2>/dev/null || {
  echo "The Python package 'cryptography' is required. On Ubuntu: sudo apt install python3-cryptography"
  exit 1
}
exec python3 scripts/codex_api_demo.py "$@"
