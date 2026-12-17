# Honest status, aligned layers, and a reviewable transaction record

Date: 2026-12-17. Status: approved in conversation (user delegated layer naming and said "plan, impl, test, update").

## Why
`bap status` predates identity, grants, session ownership and signed-policy expiry, so it cannot say why BAP is
refusing commands. Three different "5 layer" lists exist (status, the defense doc, the control plane), and the
control plane's `layers.go` hardcodes every layer as active and enforcing. Without a reviewable record of what flowed
through BAP, trust is blind: nobody can tell what BAP missed or got wrong.

## Goals
1. `bapedge status` reports only what is evidenced, and covers policy freshness, identity, grants, approvals, and
   per-layer evidence with counts and last-seen times.
2. One vocabulary. Two orthogonal axes, both documented and both shown in status:
   - **Layers L1-L5 (where an action can be intercepted):** L1 native hooks, L2 BAP MCP, L3 terminal shims,
     L4 execution broker + OS boundary, L5 gateway PEP.
   - **Controls C1-C5 (which check ran; the wire `defense_observations[].layer` value, unchanged):**
     C1 hook block, C2 broker policy, C3 content pinning, C4 anomaly risk, C5 control-plane attestation.
3. `bapedge history --review` produces a non-interactive, multi-session transaction review (text and `--json`) that
   flags suspected BAP misses and mistakes.
4. Docs: install -> enroll -> which layer/control starts working at each step; real logs and transactions shown.
5. Jira-ready ticket drafts for everything found and fixed.

## Non-goals / anti-goals
- No wire-format change to `defense_observations` (dashboards and tests depend on it).
- Status must never claim a layer works without received evidence ("observed" is not "enforced everywhere").
- No new parallel review command; extend `history`.
- Not touching policy, grants or approval semantics.

## Approaches considered
1. Renumber everything to one list - breaks the dashboard/tests wire contract; rejected.
2. Two named axes with an evidence-derived mapping (chosen) - no wire change, removes the ambiguity by naming.
3. Docs-only fix - leaves status blind; rejected.

## Defects found (fixture list for tests and Jira)
- D1 status prints the admin token in the dashboard URL.
- D2 `vv1.15.13` double v.
- D3 no policy freshness / expiry line; expired signed policy is invisible until commands are refused.
- D4 no identity, grants, approvals or ownership in status.
- D5 `identity whoami` with a stale `identity.addr` says "connection refused", not "service not running".
- D6 expired-policy denial carried the "not in approved whitelist" suggestion (wrong remediation).
- D7 three SPIFFE ID shapes in use (`/agent/<name>`, `/workstation/../principal/..`, `/host/../agent/../i-..`).
- D8 audit ledger spread over 10 files in 3 state dirs; `sess-cchook-*` test sessions mixed with real ones.
- D9 legacy `review_session.sh/.ps1` shadows the Go `history` command.
- D10 control plane `layers.go` reports constants as active/enforcing.
- D11 the Python `bap` wrapper prints a traceback on Ctrl+C.
- D12 "Logged Events" label counts retained local rows, not lifetime events.
- D13 first command of an enrolled session spent ~9 s pre-execution when the control plane was cold.

## Build order
1. `status_sections.go` (+tests): token-safe URL, version formatting, policy freshness, grants/approvals, identity
   service state, control evidence. Wire into text and JSON status.
2. `identity whoami` unreachable message.
3. `internal/history/review.go` (+tests) and `history --review`.
4. Docs, showcase, Jira drafts.
5. Build to a scratch dir, run, then ask the user to install.
