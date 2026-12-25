# Close the Assessment Gaps Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** close the unsafe defaults found in the 2026-12-25 assessment, and prove one identity → grant → gateway → trace path.

**This does not close everything.** See "Not in today's work" at the end.

**Architecture:** tighten what exists. No new service, module or table. Six tasks in order; each is one commit.

**Tech Stack:** Go (`bap-controlplane`, `bap-edge`), Python (`quickstart/smoke.py`), GitHub Actions.

**Spec:** `BAP_CODEX_IDENTITY_GRANT_SCALE_SPEC.md` (in the owner's Downloads folder, not in the repo), plus the assessment of it. The findings this plan closes are restated in each task.

## Start gate

Do not start until all of these are true:

- [ ] The SPIRE session's changes are committed (`perf/spire/run.sh`, `spire-interop.yml`, its plan, `spire_live_test.go`). Task 1 edits `run.sh`.
- [ ] anandbap/bapltd#62 is merged (it showed as open on 2026-12-25).
- [ ] `git status` shows nothing but `ci-results/` and this plan file.
- [ ] Cluster Test and SPIRE Interop are green on that commit. If not, fix that first: nothing below can be judged on a red base.

## Global Constraints

- No new Go modules. No new database tables.
- Run `go vet` and `go test` for the module touched, then `git add`. The user commits and pushes.
- Shell commands go through `bapedge exec`. If one needs approval, give the user the command to run.
- A test that did not run is reported as not run, never as passed.

## Review Focus

- A SPIFFE workload that works today with no `BAP_SPIFFE_GRANT_IDS`: it is now refused, and the error must name the variable (Task 1).
- SPIRE's Workload API returns the same cached JWT-SVID for minutes: the same key must be able to use it again (Task 2).
- A SaaS token client still calling `/oauth/token`: it must get a clear 404, and `/oauth2/token` must be unaffected (Task 3).
- The identity service cannot start, the control plane is unreachable, or the agent is refused at `bapedge claude` start: Claude must still start without an identity, except where SPIRE is present, which fails closed (Task 4).
- A denied call in the end-to-end run: the backend must receive nothing, not only the client an error (Task 5).

---

### Task 0 (recommended first): The dashboard stops handing out the admin token

Today: `ui.go` writes the admin token into the dashboard page for any loopback visitor, so a governed agent on the same machine can read it and approve its own requests. Another session's audit reported this; the code is still there.

**Files:**
- Modify: `bap-controlplane/internal/api/ui.go` (delete `injectLoopbackToken`), `internal/dashboardui/web/v2.html`, `v3.html` (where they read `bap-admin-token`, fall back to their sign-in form)
- Test: a new case beside the other route tests

- [ ] **Step 1: Failing test:** with an admin token set and `RemoteAddr` `127.0.0.1:1234`, GET of each dashboard page does not contain the token.
- [ ] **Step 2: Run** it. Expected: FAIL.
- [ ] **Step 3: Implement** the deletion. Check `dashboardui/server.go` for a second copy.
- [ ] **Step 3b: Keep it in line with named sign-in** (`docs/admin-and-workload-identity.md`). `v3.html` unlocks admin only with a token string, so a person signed in at `/admin/signin` would look locked out once the injected token is gone. On load, call `GET /admin/me` (as `index.html` does): role `admin` unlocks without a token, role `viewer` stays read-only. Offer a link to `/admin/signin` beside the token prompt. The token keeps working, as the doc says.
- [ ] **Step 4: Run** `go test ./internal/api ./internal/dashboardui`. Expected: PASS. The user opens the dashboard and signs in.
- [ ] **Step 5: Commit** `Stop putting the admin token in dashboard pages`.

The same audit reported an old admin token in public git history. Replacing it is the owner's job, whether or not this task runs.

### Task 1: Federated grants need an allowlisted ID and a named operation

Today: with a static bundle, no allowlist and grant rules off, any workload in the trust domain gets a grant with scope `*` and no action or resource.

**Files:**
- Modify: `bap-controlplane/internal/api/spire_bundles.go` (`mayExchange`), `federation.go` (`tryFederatedSVIDExchange`)
- Modify: `docs/admin-and-workload-identity.md`, `perf/spire/run.sh`, `spire_interop_test.go`, `spire_live_test.go` (set the allowlist wherever they exchange an SVID)
- Test: `spire_bundles_test.go`, `federation_test.go`

**Interfaces:**
- Produces: `mayExchange(trustDomain, id string) bool` is true only when `id` is listed in `BAP_SPIFFE_GRANT_IDS`, for static and live bundles alike.

- [ ] **Step 1: Failing tests**
  - In `TestSPIFFEGrantAllowlist`, change `"static, no list"` to `want: false`.
  - In `TestFederatedSPIRETokenExchange`, `t.Setenv("BAP_SPIFFE_GRANT_IDS", "spiffe://spire.corp.internal/ns/prod/sa/payments-worker")`.
  - Add `TestFederatedExchangeNamesItsOperation`: each of these returns 400: no action; empty identifier; action `"*"`; identifier `"*"`; identifier `"/*"`.
  - Same test: a valid request with `scope=*` returns a grant whose `Scopes` is exactly `["orders:read"]`.
- [ ] **Step 2: Run** `go test ./internal/api -run "SPIFFE|Federat" -v`. Expected: FAIL on the new cases.
- [ ] **Step 3: Implement**
  - `mayExchange`: drop the static-bundle fallback. The refusal message keeps naming `BAP_SPIFFE_GRANT_IDS`.
  - `tryFederatedSVIDExchange`: require non-empty action and identifier, and `authz.CheckBoundedTarget(nil, action, resource) == nil`.
  - Pass `[]string{action}` as the requested scopes; ignore the form's `scope`.
- [ ] **Step 4: Run** `go test ./internal/api ./internal/authz`. Expected: PASS.
- [ ] **Step 5: Docs and commit.** Say in the doc that the allowlist is required (breaking change). Message: `Require an allowlisted SPIFFE ID and a named operation for federated grants`.

### Task 2: A JWT-SVID stays with the first key that used it

Today: the exchange never records the SVID, so a stolen one works with any key until it expires.

**Files:**
- Modify: `bap-controlplane/internal/api/federation.go`
- Test: `federation_test.go`, `spire_bundles_test.go`, `spire_interop_test.go`

**Interfaces:**
- Consumes: `s.recordProof(key []byte, expires time.Time) (bool, error)`, `s.durable`, `durableFixture(t, dir) *Server`.

- [ ] **Step 1: Failing test** `TestFederatedSVIDIsBoundToItsFirstKey`, on a `durableFixture`, one SVID: key A → 200; key A again (new DPoP proof) → 200; key B → 401; key B again → 401.
- [ ] **Step 2: Run** it. Expected: FAIL, key B gets 200.
- [ ] **Step 3: Implement**
  - Refuse the exchange when `s.durable == nil`, as `attestedBy` does.
  - On **every** exchange, known key or not, record `sha256("bap/federated-svid\x00" + header + "." + payload)` after the instance lookup by JKT and before `Register`, with expiry `now + 24h` (as `attestedBy` does).
  - Not fresh and no known instance for this JKT → 401. Nothing is registered, so a second try is refused too.
- [ ] **Step 3b: One more case:** key A uses SVID 1, then SVID 2; key B with SVID 2 → 401.
- [ ] **Step 3c: Document the trade-off** in `admin-and-workload-identity.md`: SPIRE caches a JWT-SVID per audience, so a restarted workload or a second replica with a new key must ask for one with an extra unique audience (as `spireapi.fetchJWTSVID` does), or wait for rotation.
- [ ] **Step 4:** Move the other federated exchange tests onto `durableFixture`. Run `go test ./internal/api`. Expected: PASS.
- [ ] **Step 5: Commit** `Bind a federated JWT-SVID to the first key that presents it`.

### Task 3: One token service

Today: `/api/v1/sts/token`, `/api/v1/oauth/token` and `/oauth/token` apply no grant rules and no kill switch, and return a token that no gateway or provider accepts.

**Needs the owner's yes before starting:** this removes routes, including the writer of the SaaS bindings that commit `720ec0fa` just made shared across nodes. The recommendation is to remove them, because BAP is not live (ADR-016).

**Files:**
- Modify: `bap-controlplane/internal/api/handlers.go` (the three registrations), `sts.go` (delete `handleSTSToken` and what only it uses; keep `handleSTSInspector`)
- Modify: `sts_test.go`, `sts_single_use_test.go`, `token_routes_test.go`, `perf/cluster/cluster_test.go` (~L304), `perf/cluster/strong_test.go` (~L409)
- Modify: `docs/REQUIREMENTS_FROM_CODE.md` (~L399), `oauth.go` (comment ~L310 and error text ~L327 name the removed route), `dashboardui/web/v3.html` (~L834 names it too)

- [ ] **Step 1: Failing test** in `token_routes_test.go`: each of the three paths returns 404 for an admin caller.
- [ ] **Step 2: Run** it. Expected: FAIL with 200.
- [ ] **Step 3: Implement** the deletion. Delete a test only if it covers nothing but this handler. The cluster suite already covers single use through `/oauth2/token`, so delete the legacy cases there once you have confirmed each has a counterpart; port any that does not.
- [ ] **Step 4: Run** `go vet ./...` and `go test ./...` in `bap-controlplane` and `perf/cluster`. Expected: PASS (cluster tests skip without the cluster: report that).
- [ ] **Step 5: Commit** `Remove the legacy token exchange; /oauth2/token is the one token service`.

### Task 4: `bapedge claude` gets a real instance identity

Today: only `bapedge agent` and `identity run` register an instance. `bapedge claude` and hook sessions are labels.

Sandboxed launches already go through `RunAgent`, which registers. This task is the other branch.

**What it delivers:** Claude itself has a revocable instance. Its tool calls and hook receipts are still labels.

**Files:**
- Modify: `bap-edge/cmd/claude_lifecycle.go` (`RunClaude`, at the `child.Start()` call, ~L457)
- Test: `bap-edge/cmd/claude_startup_windows_test.go`

**Interfaces:**
- Consumes: `ensureIdentityService(identityAddr("")) (addr, err)`, `identityd.StartHeld(child)`, `startAgent(addr, "claude", child.Process.Pid)`, `identityd.AddrEnv`. Follow `identity_cmd.go` ~L187-210 for hold, register, resume and abort.

- [ ] **Step 0: Check two things before writing code.** (1) `identityd.StartHeld` must work with the command `claudeCLICommand` builds (context cancel, journal PID, `Wait`). (2) How `identityd` attributes a process started by the instance, and what `bapedge grant` (`grant.go` ~L95) does there once it inherits `identityd.AddrEnv`. If either breaks Claude or its tools, stop and tell the owner.
- [ ] **Step 1: Failing tests** against a fake identity service: (a) `/v1/start` receives `definition: "claude"` and the child's pid, and the child's environment has `identityd.AddrEnv`; (b) the service refuses with `agent approval required` → Claude still runs, with a warning; (c) SPIRE evidence present and registration fails → `RunClaude` returns an error and the child does not run; (d) without SPIRE, the service cannot start → Claude runs, with a warning; (e) without SPIRE, `/v1/start` fails because the control plane is unreachable → the same; (f) `bapedge grant` run from the child behaves as it does under `identity run`.
- [ ] **Step 2: Run** `go test ./cmd -run Claude -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the `identity run` hold-and-register sequence, but not its failure rule: without SPIRE, **any** identity failure warns and starts Claude with no identity (and no `identityd.AddrEnv`).
- [ ] **Step 4: Run** `go test ./cmd`. Expected: PASS.
- [ ] **Step 5: User check on Windows:** run `bapedge claude`; the `/agents` page shows an instance with assurance `process`; it ends when Claude exits.
- [ ] **Step 6: Commit** `Register an instance for bapedge claude`.

Hook sessions, Copilot and Codex stay labels. The assurance ceiling stays `process` until the identity service runs under its own account.

### Task 5: One proven path

The `perf` harness already runs agent → single-use grant → gateway → backend, with refusals. Add the two things it does not show.

**Files:**
- Modify: `perf/loadgen/main.go` (checks, ~L376; stub backend, ~L581)

- [ ] **Step 1:** Confirm the cluster run's backend is the loadgen stub. Give it a hit counter.
- [ ] **Step 2:** Add check `A refused call never reaches the backend`: for no grant, another agent's key and a spent grant, the counter does not move.
- [ ] **Step 3:** Add check `The audit trail holds the use and the refusal`: both are found by the grant ID in the control plane's audit events, with the same agent instance. If the refusal is not recorded, that is a finding: report it before changing the server.
- [ ] **Step 4:** There is no Docker on this machine: push and read the Cluster Test report. Until then, report NOT_RUN.
- [ ] **Step 5: Commit** `Check backend effects and the audit trail in the grant workflow`.

`quickstart/smoke.py` stays the separate human-over-MCP path. It already checks a refused tool, a refused method and a made-up token.

### Task 6: Measure, and fix the stale docs

**Files:**
- Create: `docs/qualification/identity-grant-status.md`
- Modify: `docs/capability-matrix.json` (the `Persistence` row and `reviewed_at`), `perf/cluster/README.md` (the per-node list)

- [ ] **Step 1:** The user runs Cluster Test on the merged commit. Record SHA, one-node and three-node throughput, p50/p99 and lock statistics.
- [ ] **Step 2:** Write the status page: one row per spec item ID (45), each with status (`in source`, `partial`, `missing`, `not checked`), evidence link and next step. Mark P0 again with no more than 10 items.
- [ ] **Step 3:** Fix the two stale files. Run the tests that read `capability-matrix.json`.
- [ ] **Step 4: Commit** `Record identity and grant status against the spec`.

The lock change (phase 3 of the write-scaling plan) is decided from step 1, not before.

---

## Not in today's work

| Item | Why not | What it needs from you |
|---|---|---|
| Action and resource required on the other grant paths | Enrolled dev workstations have scope `*` (`handlers.go` ~L1000), so their agents can also get a grant with no action or resource. Open gap; callers must be checked first | A yes to do it after Task 1 |
| Grant rules and agent approval on by default | Every grant is refused until rules exist, which breaks the quickstart, cluster tests and demos | A yes, after Task 4, plus a starter rule set |
| Identity service under its own account | Installer and native Windows acceptance | An admin install on a test machine |
| Stored consent and unattended mandates | A new authority model; needs a design first | Which workflow comes first |
| AWS workload federation | Cannot be qualified on fixtures | An AWS test account and role |
| SCIM | New provisioning surface | Which identity provider |
| Credential broker with refresh and rotation | A new contract | Which connector comes first |
| Lock sharing across nodes | Risk of a grant being spent twice | The numbers from Task 6 |
| A2A, parity dashboard, 100,000 agents, tenants inside one control plane | Recommended against for now | Say so if you disagree |
