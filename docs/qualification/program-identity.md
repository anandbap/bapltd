# Program identity check

Date: 2027-01-01. Only what was seen to work is marked PASS. "Not run" means nobody has seen it work yet.

## Tests

| Check | Result |
|---|---|
| `go test ./...` in bap-controlplane | Not run since the last change |
| `go test ./...` in bap-edge | Not run since the last change |
| `go test ./...` in bap-gateway | Not run since the last change |
| `go test ./...` in cchook | Not run since the last change |
| Every console `.cjs` test | Not run |
| `python -m pytest tests/test_gateway_pull_e2e.py -q` | Not run |

## What the end to end test checks

A plain script that only calls `BAP_GATEWAY_LOCAL`:

1. is allowed by a rule,
2. is refused without a rule,
3. is refused after its identity is revoked,
4. is refused, as a local identity, by a gateway that accepts only enterprise ones.

A direct call to the gateway with no identity gets 401.

## How to use it

1. An administrator sets **Setup → Trusted places**. Use folders that people cannot change.
2. Start the identity service with `bapedge identity serve --gateway URL --audience NAME`.
3. Start the program with `bapedge identity run -- python script.py`. The first run asks for approval.
4. The program sends plain requests to `BAP_GATEWAY_LOCAL`.
5. To accept only enterprise identities, start the gateway with `--identity enterprise`.

## Limits

- With no trusted places, every program has a local identity.
- An agent started through a socket gets no `BAP_GATEWAY_LOCAL`.
- S3 routes need a grant. An identity is not enough.
- `--identity` does not cover the MCP route, where a person signs in.
- With handoff on, project scripts run without approval. BAP does not read them.
- The end to end test covers a local identity. Nothing here checks an enterprise one from a real protected folder.
