# Release 1 check

Date: 2027-01-01. Only what was seen to work is marked PASS. "Not run" means nobody has seen it work yet.

## Tests

| Check | Result |
|---|---|
| `go test ./...` in bap-controlplane | PASS (Windows) |
| `go test ./...` in bap-edge | PASS (Windows) |
| `go test ./...` in bap-gateway | PASS (Windows) |
| `go test ./...` in bap-layers | PASS (Windows) |
| `go test ./...` in cchook | PASS (Windows) |
| `go test ./...` in copilot | PASS (Windows) |
| Race tests for the API, setup and gateway code | Not run: no C compiler on this machine |
| `python -m pytest tests -q` | FAIL (Windows): 371 passed, 1 failed (cross-folder write test), control plane stopped, two files skipped |
| Every `.cjs` test | PASS (Windows) |
| `scripts/check_cli_reference.py` | PASS (Windows) |
| `scripts/check_capability_claims.py` | PASS (Windows) |
| `scripts/identity_demo.py --strict` | FAIL: S2 and P6 exposed (cause not checked) |

## By hand

| Check | Result |
|---|---|
| Upgrade: new control plane on a copy of an old database, old files still set | Not run |
| A person new to the console adds an API, sets a limit, approves one call and stops an agent | Not run |
| One real card in a Teams test channel | Not run |

## Not in this release yet

- Licence change (Task 1.2): waits for the owner.
- Top folder clean-up (Task 1.3): waits for a passing test run.
