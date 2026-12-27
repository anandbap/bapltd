# JIRA stories

Work being done and work finished. Work waiting for its turn is in [docs/BACKLOG.md](docs/BACKLOG.md).
These are drafts kept in the repository; the real Jira was not checked. Ticket text:
[status, layers and audit](docs/jira/2026-12-17-status-layers-audit-tickets.md),
[identity and roles](docs/jira/2026-12-20-identity-roles-tickets.md), [SPIFFE](jira-spiffe.md).

## Active, in order

### Connector tools: checked everywhere, and approvable (NEW-41 item 5)
Done 2026-12-25: Go tests and a live `bapedge run claude` check passed. Developer approves once per tool per session
([design](docs/superpowers/specs/2026-12-25-connector-tool-approval-design.md),
[plan](docs/superpowers/plans/2026-12-25-connector-tool-approval.md)). The problem was:
- The standalone hook (`cchook/interceptor.go`) allows a tool that is not a shell and names no command or
  target, a connector tool that sends or deletes included. From reading the code.
- `bap run claude` and the managed hook refuse such a tool, and no approval or rule can allow it
  (`TestUngrantableNativeToolRaisesNoApprovalRequest`).
- The adapter takes `tool_input.command` as a shell command whatever the tool is called, so a connector
  call carrying a harmless command may pass as a local read. From reading the code, not tested.

**On hold:** `bap run` for Copilot ([plan](docs/superpowers/plans/2026-12-25-bap-run-copilot.md)), OpenCode
and Antigravity.

### 1. Quieter approval prompts
Done 2026-12-25 ([say less](docs/superpowers/specs/2026-12-25-quieter-prompts-design.md)): one copy of the
permit guidance per session, short refusals said once, each action once (NEW-12), and "do not nest". Go tests
and the HITL and ZSP Python tests passed. Left:
- Command output before a short receipt.
- Compound commands recorded by their real actions (NEW-13): done 2026-12-26, Go tests pass. The audit
  records the most consequential part (one action per record).
- Approval counts: done 2026-12-26 as `bapedge zsp stats`, Go tests pass.
- Decide which other checks can be approved for a session (NEW-22).
- `git reset --hard`, `clean`, `rm` and `branch -D` always need a person: no remembered rule or auto-approve
  window: done 2026-12-26, Go tests pass. The same for `restore`, `checkout` of files and forced
  checkout or switch: done 2026-12-26, Go tests pass.
- Portable install (server and client in one folder): done 2026-12-26, install, enrollment and an approved
  agent command work. Approval messages now write
  the folder's path, and a terminal header names the sandbox (developer reports working). Gateway isolation written (developer reports it
  works). A real grant is spent through it (developer reports).
  Envoy demo and sandbox README added (developer reports they work).
  See `docs/superpowers/specs/2026-12-26-portable-install-design.md`.
- Program exceptions (signed, by file hash, with owner and expiry; control plane screen): done
  2026-12-26, Go tests pass and checked live in the sandbox. Not done: publisher signatures, programs
  found through `PATH`.
  [Design](docs/superpowers/specs/2026-12-26-program-exceptions-design.md).
- Read the session's own tool results (NEW-41 item 1). Items 2 (a quoting refusal no longer reads as
  permanent) and 4 (`bapedge version` and `status` run without approval) were found already fixed on
  2026-12-26.

### 2. Permission layers checked in one place (NEW-59)
- One function evaluates the five layers for every caller (token exchange, delegation, SVID, database
  certificate, database sessions, and any other found).
- It logs which layer refused. No change to what is allowed.
- [Design](docs/superpowers/specs/2026-12-25-permission-layers-design.md). First, one change: database certificates
  and open sessions now recheck the role, as other paths do (tests pass). The shared function is built (tests pass).

### 3. Time-limited, approved access
Starts after story 2, so expiry is checked in one place.
- A request with a purpose, approved by someone else; a solo developer can use the existing
  "requester after sign-in" setting.
- Access expires on its own, can be revoked, and covers subagents. Shown on the dashboard and in the audit.
- Look first at what to reuse: `internal/writeapproval` and `internal/governance`.
- Expiry of standing permissions is done (below). Requests with a purpose and a second approver are not.
- [Design](docs/superpowers/specs/2026-12-25-time-limited-access-design.md): built; Go tests pass and checked live on 2026-12-25.

### 4. Shell agents and time-limited access: open limits and usability

Found while checking both live on 2026-12-26.

Limits:
- Approval names a file, not everything that runs: PowerShell profiles (unless `-NoProfile`), variables such as `NODE_OPTIONS`, and a script's imports are not covered. Profiles and variables not yet tested.
- A script is hashed once, at registration, and read by the interpreter just after.
- Launchers (`env`, `conhost`, `sudo` and others on a fixed list) are refused: done 2026-12-26, Go tests pass.
- A shell that is not on `PATH` and has another name is not recognised.
- `scripts/identity_linux_check.py` was changed and has not been run on Linux.
- `identity_demo.py --strict` reports one gap (S2): `bap-edge/internal/identity/cryptographic_agent.go`
  signs with a shared secret. Checked 2026-12-26: the code is in use (`EnsureSessionPrincipal`). Changing
  the algorithm alone would gain little, because the secret and the agent's private key are both files the
  same user can read (gap S3). It needs the identity service with its own account (backlog).

Usability:
- `status` and `heal` report a plugin hook program that differs from the installed `bapedge` (HEAL-006):
  done 2026-12-26, Go tests pass. Found when an outdated copy refused a connector tool with no approval
  possible.
- Done 2026-12-26, Go tests pass (the `/agents` page and Python SDK not yet tried): a request survives its agent exiting and the next run of the same
  program picks it up; a missing script has its own refusal; `/agents` can clear a pending request without
  sign-in; the MCP server has `bap_request_access` and the Python SDK `request_access`.
- `scripts/check_cli_reference.py` skips hidden `__` commands (changed 2026-12-26, not yet run).
- A control plane without durable mode forgets enrolled hosts on restart. The refusal now says so and how to
  enroll again (2026-12-26, Go tests pass).

### 5. Agent launch rules: accept only listed forms

Built and committed 2026-12-26 (`08a51ce3`); both modules' Go tests pass. The six live checks
(extra variable, changed script, native add, scan import, `bap run claude`, `bap run codex`) passed
on the portable setup. The demos are not rerun.

- Only listed script forms, or a native program an administrator added, get an identity.
- A changed file is refused and marked as changed.
- The agent gets a built environment; extra variables have to be approved.
- `bapedge identity scan` output can be imported on the approvals page.
- Every control plane page uses the same console layout.
- Open: fleet-wide scan collection (it would send file paths from laptops).

## Waiting on a machine that can be reset

**Prove `bap run codex` on a real `managed install`** (deferred 2026-12-25). Built and committed in
`0089be0c`; Codex is not to be called supported, or merged to `main`, until this passes.
- Install with `bapedge managed install --clients codex` in Windows Sandbox or on a spare machine.
- `bap run codex` prints an identity; `.env` is blocked, `git status` runs, `git push` is handed over.
- Show that Codex loads the managed settings and that a user cannot turn the hook off.
- End or revoke the launcher's session and record what hook calls do: the hook reports Codex's own
  session ID.
- Then: handoff guidance at session start (Task 2 of the
  [plan](docs/superpowers/plans/2026-12-25-bap-run-codex.md)).

## Done

| Ticket | What | Evidence |
|---|---|---|
| NEW-1 to 5, 7, 18, 30 | Status, identity and review fixes | Marked fixed in the 12-17 ticket file |
| NEW-11, 33 | One SPIFFE ID builder and one agent principal shape | Source, CI |
| NEW-20 | `go -C <dir> test` is classified as a test | `ae9607e2`, `decomposer.go` |
| NEW-21 | Approval prompt offers approval for the session | `ApprovalNoticeFor` |
| NEW-24, 29, 31, 32, 34, 37, 38 | Ledger fields, expired requests, C4/C5, key store, identity load tests | Marked fixed in the 12-17 ticket file; CI |
| NEW-35, 36 | JWT-SVIDs; workstation proof key in the credential store | Source, CI |
| Per-agent JWT-SVIDs | Instance SVIDs | `TestInstanceSVIDIssue`, SPIRE interop in CI |
| NEW-39, 40, 42, 43 | Sandbox hardening, harness tools, danger zone, Events tab | PR #50; Linux and macOS results of NEW-39 not verified |
| NEW-45 to 55 | Agent identity, roles, fewer approvals | Commits in the 12-20 ticket file |

The sections below were moved from `PENDWORK.md`.

## 2026-12-25: zero standing privileges

Ticket numbers are not assigned yet.

| What | Evidence |
|---|---|
| **Handoff** (was story 1): a person runs what is risky, by default; the agent is told up front ([design](docs/superpowers/specs/2026-12-25-handoff-design.md)) | `2f0a226d`, `629100df`; tried by the developer |
| **`bap run claude`**: an identity at launch or no start; Claude's sign-in host allowed in the sandbox | `c6470557`, `2bfe9d81` |
| **Registration**: an unknown program can ask to be registered and runs restricted (files only, `local:` ID) until approved | `dfe03767`, `f45b7ada`, `042e5845`, `6fa39b68` |
| **Approval for every agent identity**, federated workloads included, with no switch to turn it off | `6c23ee11`, PR #67 merged |
| **Expiry**: trusted paths, egress allows and grant rules expire; a record with no date grants nothing | `1ce2ec2b`, PR #68 |
| Identity and grant gaps from the spec assessment; identity shown at launch | `dab9a7c4`, `e577b7f1`, `28323335` |
| Sign-in and views: administrators by email, My history, `bapedge mysessions`, pages by role, new installs strict | `b0f584fc`, `6fb5834c`, `fe14de0d`, `3fb70e44`, `444822aa` |
| SPIRE: interop and key rotation tests, launch attestation, live trust bundles; shared state between nodes | `4c5a4442`, `840300a5`, `5e082107`, `720ec0fa` |
| Performance and CI: fewer signature checks and writes under the lock, lock timings, fewer CI runs | `f11a9a74`, `94b1d023`, `e5599bfe` |

Developer test runs for the last three changes passed (Windows). PR #68's CI result is not recorded here.

## 2026-12-19: simpler danger zone and Events tab (BAP-1749)

The danger zone is one form with a risk tick box instead of three pop-ups. A new admin-only **Events** tab
(`GET /api/v1/admin/events`) shows registrations, heartbeats, policy syncs, check-ins, sweeps, refusals and admin
changes. It is held in memory (500 per kind), so a restart empties it. Managed workload registration and refused
registrations are not recorded yet. Needs a control plane redeploy.

## 2026-12-19: sandbox hardening and danger zone (BAP-1744 to BAP-1748) - merged to `main` (PR #50)

**Danger zone (BAP-1748):** no option could be switched on because the control plane did not know its public
address on Render; it now falls back to `RENDER_EXTERNAL_URL`. The dashboard, `register` and `login` show the
machine id. The developer confirmed audit mode and auto-approve on. Still open: Render's free plan forgets the
switches and machine list on restart.

**Written:** credential-safe mounts; locked `.git`, hooks, instruction files and `.env`; per-run Windows AppContainer
identity with access removed after; macOS names each loopback port and no longer opens all temp folders; `bap run`
on Seatbelt fixed; agent homes are now **per agent and per workspace** (log in again once); per-run temp folders;
port-less egress rules mean 80 and 443; more private address ranges blocked; harness tools need no permit; `sed -i`
detection; anonymous chain verify is cached for 5 s; activity stream no longer cut by the write timeout.
Agent-created empty `.claude`, `.codex`, `.bap` and `.git/hooks` folders are now left in place on purpose.

**Windows file locks, rewritten and passing (2026-12-19):** deny entries do nothing against an AppContainer
(proved by the test log), so protected paths are now cut off from their folder's permissions instead.
All changed `bap-edge` packages (`capability`, `appcontainer`, `egress`, `authz`, `cmd`) pass their tests on
Windows, and so does all of `bap-controlplane`. Trade-off: those paths stay cut off after the run
(`icacls <path> /reset` reconnects one). `cchook` passes too. The developer reports testing as working.

**Not verified by the agent:** the Linux and macOS CI results, and the time the Windows permission changes take on
this repo. The macOS service denies need a real Mac.

## Completed since initial draft

- **Performance & Durability (`bap-controlplane`):**
  - Perf run on `1.15.19` (`2026-12-18T03:35:28Z`, `durable=true`): **0 failed out of 114,389 grant workflows**, 90,821 JWT-SVIDs (ES256/EdDSA/ML-DSA-65), and 1,589,496 check-in/JWKS calls. (The earlier 1-in-106k 403 did not recur.)
  - Implemented leader–follower **group commit** (`maxDurableBatch = 128`) and no-op/audit-only fast paths in `bap-controlplane/internal/api/durability.go` (`8d7c962c`) to remove the ~550 workflows/s SQLite fsync bottleneck.
  - Bounded `auditStore.events` in RAM (`DefaultMaxInMemory = 10000`) with SQLite fallback (`d15756ac`) and added [docs/PRODUCTION_DEPLOYMENT_2K.md](docs/PRODUCTION_DEPLOYMENT_2K.md).
- **SPIFFE, Crypto & Identity:**
  - Hardened SVID kill-switch/freeze/recovery checks, `nbf`, `BAP_PREVIOUS_SECRET_KEY` rotation overlap, gateway status-list JWKS refresh + mandatory `exp`, and GET query-string RFC 9421 signing (`d15756ac`).
  - Surfaced workstation and instance SPIFFE IDs in `bap status`, `bap status --json`, V3 Workstations tab, and `/agents` UI (`96dcf835`).
  - Documented full SPIFFE/SVID/JWKS architecture & backlog in [jira-spiffe.md](jira-spiffe.md) and `identityd` + `bapedge agent` in [bap-identity.md](bap-identity.md).
- **Cross-Platform `bapedge agent` & Launchers:**
  - Implemented Windows AppContainer (`agent_windows.go`, `socket_windows.go`) and macOS Seatbelt (`agent_darwin.go`, `socket_darwin.go`) with persistent per-agent homes (`d15756ac`).
  - Wired `bap codex --sandbox` / `bap claude --sandbox` (`BAP_AGENT_SANDBOX=1`), added macOS CI checks, and made ZSP `--session` hints smart (`273b3490`).
- **Formatting & Docs:**
  - Ran `gofmt -w bap-edge bap-controlplane perf` (formatted 4 files).
  - Updated [docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md](docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md) (clarified install step 4, added Claude Code/Codex protection details and hookless-agent protection table).
  - Wrote [docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md](docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md) (MCP proxy, locked mode, L5 gateway, OS containment, miss detection, and limits).
  - Verified no `docs/scratch-*.txt` files remain.

## Softening plan, finished parts (2026-12-20)

- Reading one file in a sibling project or dependency cache needs no permit.
- A redirect to a file also needs write permission on it.
- Refusals that nobody can approve say so.
- Approving `go test` or `go vet` covers the session; `--once` approves one request.
