# Jira drafts: honest status, aligned layers, reviewable transactions

Drafted 2026-12-17. No Jira connector was available in the authoring session, so these are written to be pasted or
imported. Ticket keys are placeholders (`NEW-n`). "Fixed" means fixed in the working tree and unit-tested; nothing here
has been run through the installed binary until the install step in the epic is done.

## Epic NEW-0: BAP must show evidence, not configuration - and every transaction must be reviewable

Why: without a record of what flowed through BAP, trust is blind. Success = a reader can answer "which layer saw this,
who approved it, and what did BAP miss" from `bapedge status` and `bapedge history --review` alone.

Design: `docs/superpowers/specs/2026-12-17-status-layers-audit-design.md`.

Acceptance (epic): installed binary rebuilt and reinstalled; `status` and `history --review` output pasted in the doc
match a fresh run; no secret appears in either.

---

### NEW-1 (Security, Highest) `bapedge status` printed the administrator token - FIXED
`status` printed `.../dashboard/v3/?token=<admin token>`. Terminal scrollback and transcripts keep it.
Fix: dashboard URL printed without a credential. Test: `TestDashboardURLNeverCarriesToken`.
Follow-up: rotate the token that was exposed (operations, not code).

### NEW-2 (Bug, Low) Version rendered `vv1.15.13` - FIXED
Test: `TestDisplayVersionHasOneV`.

### NEW-3 (Bug, High) Expired signed policy is invisible until commands are refused - FIXED
`status` showed policy v1 with no freshness. The broker refused every command with "offline budget expired".
Fix: POLICY FRESHNESS section reports exactly what `Store.Current()` returns (usable / expired / missing / tampered /
kill_switch) with the remedy. Test: `TestClassifyPolicyReportsWhatBrokerWillDo`.

### NEW-4 (Feature, High) Status omits identity, grants, pending approvals - FIXED
New IDENTITY & AUTHORITY section: identity service state (running / stale_address / not_started), active vs spent
grants, pending approval IDs with the exact `bapedge zsp approve` command, and the auto-approve window state.

### NEW-5 (Bug, Medium) `identity whoami` says "connection refused" when the service is not running - FIXED
Message now says start `bapedge identity serve`. Note: the loopback address is by design; the service talks to the
remote control plane.

### NEW-6 (Feature, High) Layers and controls were three different lists - FIXED (status, docs); OPEN (control plane)
Decision: two named axes. Layers L1-L5 = where an action can be intercepted. Controls C1-C5 = which check ran
(the wire `defense_observations[].layer` value, unchanged). Status shows both with event counts and last-seen times;
a layer or control with no evidence says NOT_OBSERVED.
Open: the dashboards' layer attribution (see NEW-9). Receipts say `layer-3` for content pinning and `layer-2` for the broker, which collides with status
numbering; docs now label them C3 and C2.

### NEW-7 (Feature, High) No way to review what flowed through BAP - FIXED
`bapedge history --review [--since 24h] [--json]`: no prompts, works without a terminal, reads every ledger file,
excludes test fixtures, groups refusals by cause, and lists suspected misses (hook silent, refusal loop, expired
policy, fixtures in ledger, fragmented ledger) with a "what this review cannot see" section.

### NEW-8 (Feature, High) Approval provenance: who approved, when, and by what path - BUILT
Read in the code on 2026-12-27, not tried live: approver on approve/deny events, auto-approve on/off events, and
the approval-source table in `history --review`.
Requirement (from the user): every approval must show how it was granted - manual human, auto-approve window, policy
(no approval needed), remembered rule, or session - with who and when.
Found: executed rows carry `approval` (human | auto_approve | remembered_rule | session) but `""` conflated "policy
allowed it" with "unknown"; the `approval_approved` lifecycle event had no approver; **turning auto-approve on/off was
never written to the audit ledger**, so a window that silently approves everything left no trace of who opened it.
Fix: audit events for auto-approve on/off (who, duration, until); approver identity on manual approve/deny events;
review reports an approval-source table (human / auto_approve / policy / remembered_rule / session) and lists each
window and manual approval with time and actor. Status shows an open auto-approve window.

### NEW-9 (Bug, Medium) Control plane layers reference reports constants as active and enforcing - FIXED 2026-12-27
The layer reference has no `active`/`enforcing` fields now. The v1 dashboard says "not checked" and UNCHECKED
instead of all layers on and COMPLIANT. The activity, call and transcript APIs no longer pick a layer from the
command text or add layers, and v3 names only what was reported ("Layer not reported" otherwise). The v1
dashboard, including its made-up "Enroll Agent" row, was retired the same day.

### NEW-10 (Bug, Medium) Wrong remediation on expired-policy denial - FIXED 2026-12-27
An expired policy now says to run `bapedge login`, then `bapedge sync`. Installed `bapedge` needs a rebuild.
Other causes with no advice of their own still get the whitelist text.

The denial "signed policy offline budget expired" carried the suggestion "command executable is not in the approved
developer whitelist". The review now classifies by cause, but the broker's suggestion text still needs to be chosen by
reason class.

### NEW-11 (Bug, Medium) Three SPIFFE ID shapes in use - FIXED for agent principals (2026-12-18); the other kinds are distinct subject types
Update: an agent principal now has one shape, `spiffe://TD/workstation/W/principal/P`, built by `spiffeid.ForPrincipal`
on the control plane (principal and session registration) and at session start. The short form `/principal/P` is still
read: `spiffeid.SamePrincipal` compares either shape, so records written before the merge keep matching, and a different
principal, workstation or trust domain never matches. The short form is built only when no workstation is known. The
other kinds (`/agent/...` client, `/host/.../agent/.../i-...` instance) are different subjects, listed in `spiffeid`.
`spiffe://bap.internal/agent/claude-code` (receipt on denial), `.../workstation/<id>/principal/agent-...` (receipt on
execution), `.../host/<host>/agent/<def>/i-<id>` (identity service). Pick one scheme or document each as a distinct
subject type; receipts for one session should not change identity shape.

### NEW-12 (Bug, Medium) Approval denial text repeats the same action - OPEN
A pending-approval reason repeated `cli:gofmt:exec on workspace://current` six times. De-duplicate actions in the
reason.

### NEW-13 (Bug, Low) Compound command classified by its first word - OPEN
`cd x; go vet; go test` was recorded with `canonical_action: cli:cd:exec`. The refusal text lists the real actions
but the audit row's canonical action does not.

### NEW-14 (Tech debt, Medium) Ledger split across files and state directories - OPEN
10 ledger files across `bin\.bapstate`, `<workspace>\.bapstate` and `~\.bapstate`; test sessions (`sess-cchook-*`)
share the ledger with real ones. Review now reads all files and excludes fixtures; the root cause (one state directory
per machine, separate test state) is open.

### NEW-15 (Tech debt, Low) Two implementations of session review - OPEN
`review_session.sh` / `review_session_impl.ps1` ("Session Reviewer") shadow the Go `history` command and require a
terminal. Retire them in favour of `bapedge history` / `--review`.

### NEW-16 (Bug, Low) Python `bap` wrapper prints a traceback on Ctrl+C - FIXED 2026-12-27 (developer reports the tests and Ctrl+C checks pass)
`bap` asks its child to stop and waits 10 s (on Windows the console's Ctrl+C is the request). The control plane
now finishes requests in flight before exiting. Still open: `bapcontrolplane stop` kills outright on Windows, and after 200 ms elsewhere.

### NEW-17 (Performance, Medium) First command in a session took ~9 s to reach execution - OPEN
`pre_execution` 8.97 s with the control plane cold (`sessions/start` deadline exceeded). Session start should not
block the first command, or should degrade quickly to local governance.
From the code on 2026-12-27, not timed: with a fresh signed policy the only wait found is session start, capped at
800 ms; with an older usable policy a sync adds up to 5 s; with no usable policy and a remote control plane the
probes can wait about 42 s.
Changed on 2026-12-27: with usable rules on disk the sync wait is 2 s, not 5 s. The 9 s was not reproduced.
Still open: a failed sync does not update `LastSync`, so while the control plane hangs every command waits, not only
the first; an expired lease takes the slow probe path. Found on the way and fixed for `bapedge exec` only: with the
control plane slow or down, an enrolled machine judged commands by a `policy.cedar` in the project folder instead of
its signed rules. `bapedge why` and the MCP server had the same gap, also fixed: on an enrolled machine they use the
signed rules and stop if those cannot be trusted. In any build made without `-tags devoverride`, an enrolled machine now also ignores `--policy`
and `BAP_POLICY_PATH` unless an administrator has switched the developer override on for it, and `exec` and `mcp`
ignore `--server`. Still open, from the code: `BAP_STATE_DIR` makes a machine look unenrolled for local commands;
`sync`, `watch` and `delegate` still take `--server`.
Gateway, 2026-12-27: `BAP_GATEWAY_URL` on the control plane is now sent, signed, to enrolled machines. Without a
developer build or override they use that gateway, or with none set only one on the same computer. Still open:
`bapedge agent` accepts only a gateway on `127.0.0.1`, so it cannot use a gateway on another computer.

### NEW-18 (Bug, Low) "Logged Events" implied lifetime total - FIXED
Relabelled "Local Ledger ... retained on this machine".

### NEW-20 (Bug, Medium) `go -C <dir> test` is classified as action `dev:go:-C` - FIXED
Seen 2026-12-27: `decomposer.go` skips `-C <dir>` inside the workspace, and receipts show `dev:go:test`.
`decomposer.go` takes `tokens[1]` as the go subcommand, so `go -C bap-edge test ./cmd` becomes `dev:go:-C` and never
meets the `dev:go:test` tier, although `approval_session.go` (`SessionScope`) already understands `-C`. Fix: skip
`-C <dir>` only when `<dir>` stays inside the workspace (`insideDir`); an outside directory must keep asking a human.
Do this before installing a build, because a session rule records action names and would stop matching.

### NEW-21 (Gap, Medium) Approval prompt never mentions "approve for this session" - FIXED in source (the installed build is older and still shows the old wording)
The pending-approval text offers `bapedge zsp approve <id>` and the auto-approve window, but not
`bapedge zsp approve <id> --session`, which is the narrower and safer option (one session, one workspace, one shell,
signed, 4 h default, 12 h maximum). Show it when `CheckSessionApprovable` succeeds, with the scope it would cover.

### NEW-22 (Gap, Low) Session scope covers only `go test` and `go vet` - OPEN
Candidates: `gofmt -l/-d` and in-workspace `gofmt -w` (now classified narrowly), `go build` only if it can be made not
to leave an executable. Chains and pipes (`cd x; go vet | Select-Object ...`) are never session-approvable, so agents
should issue plain commands; the review could flag agents that keep issuing non-rememberable commands.

### NEW-23 (Bug, Medium) Auto-approve window open, but plain `go vet`/`go test` still waited for a human - LIKELY FIXED by NEW-20, needs a check
Not reproduced. The likely cause was `go -C <dir> test` being classified as an unknown action, which the window does not cover. That is fixed in source. To confirm: open a window with the dev build and run `go -C bap-edge vet ./cmd` through `bapedge-dev.exe exec`; it should need no approval.
Observed 2026-12-17 with a window open until 19:16Z. Not yet explained; check the ledger once window events are recorded.

### NEW-24 (Bug, High) New audit fields are dropped by both upload paths unless added by hand - FIXED (one shared field list; a test fails when a ledger field is neither uploaded nor listed as kept local, see NEW-31)
`audit.Transmit` and `audit.FlushOfflineAudit` build their payload field by field, so `approval_detail` never reached
the control plane. Regression test `TestFlushUploadsTheApprovalDetail`. Follow-up: build the payload from the struct
(one list, no second copy) so the next field cannot be forgotten.

### NEW-27 (Bug, High) Claude Code native hooks report nothing: Layer 1 is silent - OPEN
Found by the first real review (docs/BAP_TRANSACTION_SHOWCASE_2026-12-17.md). `hook_silent` for every real session,
C1 NOT_OBSERVED, plugin State Degraded / Enforcement Unverified. Native Read/Write/Edit are unrecorded. Find why the
hook callbacks never arrive (plugin install, approval in the client, or the callback path), and make `status` say which.

Findings so far (read-only, 2026-12-17):
- The workspace `.claude/settings.json` registers every hook (SessionStart, UserPromptSubmit, PreToolUse `*`, Stop,
  SessionEnd) as `C:\Users\User\bin\interceptor.exe`. That file does not exist: `C:\Users\User\bin` holds
  `bapedge.exe` and `plugins\claude\scripts\bap-hook-adapter.exe`, no `interceptor.exe`. A hook whose command is
  missing fails without blocking, so native tools run and nothing is recorded. This is a fail-open gap.
- `<state>\hook-evidence\` is empty: no adapter has ever written a callback for this machine.
- The plugin's own `plugins\claude\hooks\hooks.json` points at `bap-hook-adapter` and covers PostToolUse as well,
  but it only applies when Claude loads that plugin. The settings file above does not.
- `status` marks a plugin Degraded exactly when plugin files exist, the agent is running and no hook callback was
  seen (`cmd/plugin.go`). So Degraded is the correct reading, not a status bug.
- Unproven: whether the desktop app launch path ever loads the plugin. Confirm by running a harmless native Read and
  checking for a `hook` row in `bapedge history --review`.
Fix direction: (1) make the installer write the adapter path that exists, or fail loudly when the target is missing;
(2) make `status` check that every hook command in the active settings resolves to a file and say "hook command
missing: <path>"; (3) treat an unresolvable PreToolUse hook as a finding in `history --review`, not just silence.

### NEW-28 (Bug, Medium) Discovery receipts stay PENDING while the spool says 0 - MITIGATED, root cause unconfirmed
Done: status labels now say the audit spool and scan receipts are separate; the report upload timeout rose from 2 to 15 seconds (a slow hosted control plane likely made every upload fail); the last upload error is saved and shown by `status` under the pending receipt. Open: confirm on a real machine whether receipts now acknowledge, and if not, what the error line says.
Eight scan receipts never uploaded; `status` shows "Scan Receipt: PENDING" next to "Spool Backlog: 0 (all ingested)".
The spool figure covers audit events only. Either upload the receipts or label the line "audit events".

### NEW-29 (Bug, Low) Expired approval requests stay on disk - FIXED by `bapedge heal` (HEAL-004)
Correction: the first write-up said `req-0ced6a87` sat pending all day. That was wrong: requests live 30 minutes and
`status` already hides expired ones. The real gap is that requests which expire undecided are never cleaned up.
`bapedge heal` now sets them aside (quarantine, nothing deleted).

### NEW-33 (Debt, Medium) SPIFFE IDs were built by hand in 17 places - FIXED in source (step 1 of NEW-26)
Built: `internal/spiffeid` (identical copy in bap-edge and bap-controlplane) builds every ID BAP issues, one named
function per kind, and parses them. Output matches what was issued before; values are escaped so they cannot add a
path segment. Two tests guard it: the two copies must match, and no non-test source may build an ID without the package.
Still open, needs a decision because it changes real identities: an agent principal has two shapes,
`/workstation/W/principal/P` (named by the workstation) and `/principal/P` (named by the control plane). Both are kept
under separate names. Not done: standard credentials (JWT-SVID / X.509-SVID) and hardware-backed keys, which are steps
2 and 3 of NEW-26. The full edge `./cmd` suite was not re-run after this change; `vet` compiled it.

### NEW-32 (Gap, Medium) C5 control-plane attestation never observed - FIXED and seen live 2026-12-17 (C5 OBSERVED: the control plane verified the dev daemon's binary at check-in; two-way sync now authenticates)
Cause: the control plane judged a workstation's binary only at enrollment and when something asked for a grant
through the identity service. Everyday ZSP grants are minted on the workstation, so they never reached it, and the
verdict was stored on the control plane where `status` does not look.
Built: the daemon states the hash of its own executable at each 30-second check-in; the control plane runs the same
verifier and answers passed / rejected (with a reason) / unknown; it records control-plane evidence (an unchanged
verdict at most once an hour); the daemon keeps the answer beside the ledger and `status` shows it on the C5 line
with its age. A workstation still cannot upload layer-5 evidence. Older workstations send no hash and are not judged.
Found live (2026-12-17): the first real check-in failed with HTTP 401. The workstation transport attaches the
credential only to paths on a fixed list, and the audit-sync paths (`/api/v1/audit/sync/hello` and `/result`) were
not on it, so the two-way audit sync as a whole had never worked from a real daemon; the control-plane tests passed
because they set the header by hand. Fixed by listing both paths, with a test. `status` now also says what the last
check-in achieved (answered / no verdict / failed with the error / not attempted), so a missing verdict is explained.
Lesson: a test that builds the request by hand cannot catch a missing credential; only a real daemon can.
To verify live: deploy the control plane, run the dev daemon, run `status`. A dev build that differs from the
enrolled binary may honestly read REJECTED; that is the check working, not a defect.
Still open: nothing yet re-attests when a hash changes mid-session beyond the next check-in (up to 30 s); the
console does not yet show the verdict per workstation.

### NEW-31 (Gap, High) 14 ledger fields never reach the control plane - FIXED in source
Built: the edge upload carries all 14 fields; the control plane's event record accepts them, keeps them out of the
hash chain, and bounds each one on ingest (text 500 bytes, ids 128, a path 520, lists 32 entries of 200, process ids
and timings reset to 0 when negative or absurd). Session history entries show the caller binary, its hash, the
process tree and the error. The test that listed "kept local" fields now has an empty list, so a new ledger field
must be uploaded or justified. Still open: the fields are self-reported by the workstation, so the console should
label them evidence, not proof; and they appear in session history but not yet in the console's Review panel.
Original finding follows.

Found by `TestUploadRecordCoversEveryLedgerField` (internal/audit). The upload carries 33 fields; these stay on the
workstation: `process_tree`, `parent_pid`, `process_pid`, `caller_binary`, `caller_hash`, `lineage`, `lineage_tree`,
`root_agent_id`, `requesting_session_id`, `linked_session_ids`, `policy_eval_ms`, `pre_exec_ms`,
`destination_tenant_id`, `error`. Several are the evidence needed to answer "what did BAP miss": who the caller
binary was and its hash, the process tree, and which sessions are linked. The control plane's ingest contract and
storage must accept them first (additive, optional fields). The test keeps this list explicit: a new field fails the
build until it is either uploaded or added to the list with a reason.

### NEW-34 (Gap, Medium) C4 (anomaly risk) read NOT_OBSERVED on every clean session - FIXED in source
The risk engine recorded its check only when a command was refused, so a session with no refusals looked as if the
engine was not running. Every allowed command now reads the session's risk state (read-only: it creates no file and
changes no count) and records the level it found. Refusals are recorded as before. Needs the rebuilt dev binary and
a few commands to show in `status`. Tests: no trace left by a read, 1 denial LOW and 2 ELEVATED, no leak between
sessions, a corrupt file reads as LOW.

### NEW-35 (Feature, High) JWT-SVIDs: standard workstation identity tokens - FIXED in source, performance test added
`POST /api/v1/svid/jwt` gives an enrolled workstation a 5 minute token for its own SPIFFE ID and one audience; the
subject is always the caller's own, and a request that names another subject is refused. Signed with ES256 (what
standard SPIFFE libraries accept), Ed25519 or ML-DSA-65 (for verifiers of ours), chosen by the caller, never swapped
for another. Keys are derived under their own labels and published at `/.well-known/spiffe-bundle.json`, marked
`jwt-svid`, separate from the grant keys: neither kind can verify the other. A token must be unexpired, issued for the
verifier's audience, live at most an hour, and have a SPIFFE subject in the trust domain. The same host-proof check as
the grant endpoint applies to a workstation credential bound to a key. Not done: X.509-SVID, Workload API socket.

### NEW-36 (Feature, High) Workstation proof key kept in a file - FIXED in source (opt-in to drop the file)
The key that binds every grant to a machine lived in `proof_key.json`. It is now kept first in Windows Credential
Manager, the macOS Keychain or the Linux Secret Service (the last two through `security` and `secret-tool`, with the
secret on standard input), then an environment variable, then the file. An existing file key is copied, never
replaced; a stored value that cannot be read is never overwritten. The file is still written, because an older bapedge
reads only the file; `BAP_PROOFKEY_FILE=off` stops writing it and removes an existing copy once the store holds the
same key. The `go-keyring` library was not added (a new dependency must come through the approved mirror); a backend for
it fits the same interface. Tests never touch a real store except one throwaway Windows round trip, skippable with
`BAP_SKIP_OS_STORE_TESTS=1`. Not seen live: the macOS and Linux paths, and the migration on a real enrolled machine.

Update after the first CI run (see NEW-38): the store entry was one per Windows user, but every state directory is its own
enrollment with its own key. The entry is now named from a hash of the state directory. The store is used only by the
workstation's real installation (no `BAP_STATE_DIR`); every `go test`, every run with an explicit `BAP_STATE_DIR` and any
state directory in the temp folder keeps its key in its own file and never reads or writes the credential store. A real
install that sets its own `BAP_STATE_DIR` opts in with `BAP_PROOFKEY_STORE=os`. A missing file copy is written back from
the store unless `BAP_PROOFKEY_FILE=off`. Not tested: the sandbox rule itself has no Go unit test (under `go test` it is
always on); the Python epic32 tests on CI are its check. A key stored before this change under the old shared name is not
looked up; the key file takes over and the key moves to the new entry (not tried on a real enrolled machine).

### NEW-37 (Gap, Medium) The performance test did not cover identity - FIXED in source
`perf/loadgen` (the workflow's `bap-loadtest`) now checks, against the published build: each SVID algorithm is
accepted by a verifier that holds only the bundle; the subject is the caller; a wrong audience and a missing credential
are refused; SVID and grant keys are separate. It then issues SVIDs under load per algorithm and reports issue and
verify times in a new table. Runs only when the Performance test workflow is started by hand. Not covered there: C4 and
the credential store (they run on the workstation); a control plane test pins the merged principal shape.

Added later: the workstation check-in (`/api/v1/audit/sync/hello`) answers with a directive and a verdict on the reported
binary hash; a check-in with no credential is refused; a sweep demanded from the console reaches the workstation at its
next check-in (the control plane queues it and answers 202) and the result is reported back. The check-in, the SVID keys
(`/.well-known/spiffe-bundle.json`) and the grant keys (`/.well-known/jwks.json`) run under load, with calls per second
and p50/p95/p99 in a second new table (1000 workstations checking in every 30 s is about 33 a second). New workflow
inputs `new_endpoints`, `svid_workers`, `endpoint_seconds`. The workflow reads the usage of the published `bap-loadtest`
and passes the new flags only when it lists them, so a version that predates the endpoints runs the older stages as
before (a first attempt passed them unconditionally and failed on the first older version tried).

First run with the endpoints (local control plane, 25 agents real, 100 agents nonstop): SVID issue 1735/s EdDSA and
633/s ML-DSA-65, check-in 1375/s, key endpoints 22,000 to 30,000/s, no failures in those stages. That run also failed three
checks, of which two were mistakes in the test: the subject check assumed a workstation-shaped ID (the perf workstation is
enrolled with an app-style ID) and the sweep check expected HTTP 200 where the control plane answers 202; and the SVID
load silently skipped ES256 when its first probe was not 200 (now only a 400 skips an algorithm). Open: one request in
106,055 in the 100-agent stage was refused by the gateway with "central grant consumption unavailable; access denied".
Not diagnosed; needs the control plane log around `consumption`. The check still fails the run on it. The fixes have not
been run in the workflow yet.

### NEW-38 (Bug, High) Key store broke tests that enroll in several state directories - FIXED in source, not yet run on CI
After NEW-36, `test_05` and `test_06` in `test_bap_epic32_agent_auth` failed on the Windows CI runner with
`FileNotFoundError` for `proof_key.json`: the first enrollment stored its key under one name for the whole Windows user,
and later enrollments in other state directories found that key, returned early and never wrote their own file. The same
could happen for real whenever two state directories exist on one machine, and a test could have read or overwritten the
key of the developer's real workstation. Fixed in NEW-36's update: one store entry per state directory, and sandboxes
(explicit `BAP_STATE_DIR`, temp folder, `go test`) never touch the store. Go tests for `proofkey`, `secretstore` and
`httptransport` pass; the two Python tests have not been rerun.

### NEW-30 (Bug, Low) Status and review counted differently - FIXED
`status` read only the pending ledger (reported zero), then counted one event once per archive (356 vs 207), and
`history --review --since` was refused. Fixed with tests; also `*.cursor` files no longer count as ledgers.

### NEW-26 (Epic, High) Identity: keep the authority layer, make the identity layer standard and hardened - IN PROGRESS
Assessment 2026-12-17, from reading the code (not a security audit). Strong: per-instance credentials bound to
definition, executable hash and profile digest; proof of possession; delegation with attenuating ceilings; single-use
grants with budgets, replay cache and status list; Ed25519 and ML-DSA-65. Weak: (1) SPIFFE-shaped IDs with custom
`bap.credential.v1` tokens, so no X.509/JWT-SVID, no Workload API, no federation, and three ID shapes in use;
(2) grant and workstation keys derived from one control-plane secret, no KMS/HSM, no key-rotation found for them,
legacy one-year workstation tokens still accepted; (3) `GenerateTPMQuote` is an HMAC simulation, production
attestation is a hash allowlist and dev mode trusts the first hash seen; (4) local binding is by process (job object
or subreaper), documented as not isolation; (5) single control plane, SQLite, no HA. Order of work: one ID shape via
`trustdomain`; emit and accept JWT-SVID and X.509-SVID plus a SPIFFE Workload API facade on identityd (so SPIRE can be
the attestor and BAP the authority); KMS/HSM keys with kid rotation and a published key set; real TPM quotes; retire
legacy tokens; then HA and the WIMSE/OAuth agent-identity drafts.

Progress 2026-12-18. Done: one ID builder (NEW-33); one agent principal shape (NEW-11); JWT-SVIDs in ES256, Ed25519 and
ML-DSA-65 (NEW-35); the workstation proof key in the OS credential store (NEW-36). Decided: do not run SPIRE now, revisit
it only for interop or scale; no TPM for now. Open: X.509-SVID and a Workload API socket; retiring the legacy one-year
workstation tokens; removing the key file once no older bapedge needs it.

Recommendation for production: keep the control plane's signing keys (grants, workstation credentials, SVIDs) in AWS KMS.
Today all of them are derived from one stable secret, which is simple but means anyone who reads that secret holds every
key. In KMS the private key never leaves the service, every signing call is logged in CloudTrail, access is an IAM
policy, and rotation is a new key with a new `kid` published next to the old one. ES256 maps directly to a KMS
`ECC_NIST_P256` key. Before relying on KMS for Ed25519 and ML-DSA-65, check the key specs your region offers at deploy
time; until both are available there, those two stay derived from the secret. `jose.Sign` takes a `crypto.Signer`, so the
change is a KMS-backed signer (plus converting KMS's DER ECDSA signature to the raw form JWS needs). A developer's
workstation keeps using its own credential store (NEW-36); KMS is for the service, not for laptops.

### NEW-25 (Feature, High) Two-way audit sync: edge announces and catches up, control plane can demand a sweep - BUILT, control plane deployed
Sync state is now stored in the control plane's database, so a pending sweep request and the last report survive a restart or redeploy. Still to confirm on a live pair: the edge daemon must be the dev build (the installed one predates it).
Built 2026-12-17. Control plane: `internal/syncstate` (rules), `POST /api/v1/audit/sync/hello` and `/result`
(workstation), `POST /api/v1/admin/sync/request` and `GET /api/v1/admin/sync/status` (administrator), console panel
"Is every workstation's record here?". Edge: `audit.CheckIn/Sweep/ReportSweep`, daemon worker every 30 s (first after
2 s), each demand performed once. A sweep is demanded when an administrator asks, or a workstation holds unsent events
and nothing has arrived for 5 min (2 min cooldown). Held in memory on the control plane. Not done: a full historical
re-upload from the recovery archive; sync state surviving a control-plane restart; `bapedge status` showing the
workstation's own last check-in; a console control to demand a sweep from one workstation only when it is offline.
Original proposal follows.
Today: the daemon flushes its spool every 5 s while it runs, and `sync`, `status` and `watch` flush on demand. Nothing
tells the control plane "I have events you have not seen", it cannot ask for them, and a session batch refused with
HTTP 403 is retained with no one told. Proposal: (1) edge `hello` manifest on daemon start, enrollment and reconnect
(unsent count, oldest unsent, ledger tail hash) followed by an immediate flush; (2) control plane tracks last event per
workstation and answers hello and heartbeat with a `sync` directive when a live workstation has sent nothing for N
minutes, the manifest shows a backlog, or an administrator pressed Request sync in the console; (3) edge runs the
flush plus recovery-archive replay and reports `{sent, remaining, refused, errors}`; the console shows last sync,
demanded or not, per workstation. Pull of already-retained records only: the directive cannot execute anything.

### NEW-39 (Security, Highest) Sandbox boundary hardening (BAP-1744) - MERGED 2026-12-19 (PR #50); Windows passing; Linux/macOS CI results not verified
Fixes from two code reviews of `bapedge agent` and `bap run`: credential mount check ran the wrong way; agents could
write `.git/hooks`, `.git/config`, `.claude/`, instruction files and read `.env`; one exit unlocked another run's
folders; `.git` pointer files and renaming `.github` bypassed locks; Windows access was never removed; macOS allowed
`localhost:*`. Acceptance: `go test ./...` passes on Windows; `TestSandboxEscapeAttempts` passes on Linux and macOS CI.

### NEW-40 (Bug, Medium) Harness tools refused; `sed` writes and reads mislabelled (BAP-1745) - MERGED 2026-12-19 (PR #50), tests pass on Windows
`Skill` and the task list got "no approval can authorize". `sed -Ei` passed as a read. Open: confirm that shell commands
inside a skill file reach BAP's hooks, else remove `skill` from the exempt list.

### NEW-41 (Bug, Low) BAP refusals that are wrong or unhelpful - OPEN
1. Reading the session's own `tool-results` folder (outside the workspace) is refused.
2. A quoting rule refusal says "CEASE attempts to access this resource", which reads like a permanent denial.
3. `bapedge` nested inside `bapedge exec` asks for approval of the whole batch; say "do not nest" instead.
4. `bapedge version` and `status` should be read-only.
5. `cchook` allows unrecognised non-shell tools, including connector tools that send or delete. Fixed by
   a2284c9b (2026-12-25). Left: a tool that is not `mcp__` and has a `command` argument is judged as a command.
6. Agents can edit BAP's own policy code and CI workflows with no approval. CI workflows: code written 2026-12-28,
   not yet verified. Policy code: waits for the company list (Part 2 of the sensitive-paths plan).
7. Developer report 2026-12-19: auto-approve needs the danger zone, and the machine id it asks for is not the one
   shown at registration (that is the instance id). Code written: the dropdown shows both, and `bapedge register`
   and `bapedge login` print the machine id. Developer confirmed it working.

### NEW-42 (Bug, Highest) No danger zone option can be switched on for a Render deployment - FIXED 2026-12-19
Audit mode and auto-approve could not be used. The control plane took its public address only from `BAP_PUBLIC_URL`,
which `render.yaml` never set; it now falls back to `RENDER_EXTERNAL_URL`. Confirmed working by the developer on a
real machine. Still open: the free plan loses switches and the machine list on every restart (needs persistent
storage).

### NEW-43 (Feature, High) Simpler danger zone and an admin Events tab (BAP-1749) - CODE WRITTEN 2026-12-19
One form with a risk tick box replaces three pop-ups. `GET /api/v1/admin/events` and the Events tab show what
machines are doing. Open: events are in memory only and are lost on restart or spin-down.

### NEW-19 (Gap, Medium) Layer 1 hook plugins Degraded/Unverified for 4 of 5 clients - OPEN
claude-code, copilot, antigravity, codex plugins show Degraded; no hook evidence in 24h while the broker reports.
Investigate per client whether the hook is unapproved, not installed, or not firing.
