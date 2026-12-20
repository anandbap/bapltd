# Pending work: where things stand (updated 2026-12-19)

## Next: soften BAP without weakening it (plan from the 2026-12-19 session review)

**Goal:** an agent does ordinary work without stopping, a person is asked only about real risk, and every refusal
tells the agent what to do next.

**First, finish the open work**

1. Done: the `dismiss_task` fix and its two tests are committed (`730dd84e`). The developer ran the tests and they
   were fine.
2. In a live session `cd bap-edge && go test ...` used up a fresh approval: the broker accepted it, then bapsh asked
   for `go test` again. The same shape passes against the source, so the old installed `bapedge` is the likely cause.
3. Start one session with the usual launcher on a new build. The launcher `pin` changes in `88f312c4` have never run.

**Target behaviour**

| Action | Treatment |
|---|---|
| Read, search, edit inside the workspace | Allow (works today) |
| Read sibling projects and dependency caches | Allow |
| Tools that only change the agent's own window | Allow |
| Test, vet, build inside the workspace | Ask once per session, or pre-approved per project |
| Push, delete, network access, installs | Ask each time |
| Credentials, policy files, self-approval | Refuse |

**Steps, in order**

1. **Done (2026-12-20): sibling and cache reads.** A file-read tool needs no permit for one file in a sibling
   project (not dot folders, credential files or BAP state) or in a dependency cache's artifact folder. There are no
   siblings when the workspace sits directly in the home folder. Writes, searches and shell commands outside the
   workspace are unchanged. Key and secret file names (`keyFileRe`) are refused too. Limits: a secret kept in an
   ordinary-named file (for example `application.properties`) is readable; Windows junctions are not resolved (the
   workspace check has the same limit).

   **Fixed (2026-12-20):** the permit checks ignored redirects, so for `cat a > b` the approval request and receipt
   said `fs:file:read`, and a grant covering reads covered the write. (The read exemption and automatic batch grants
   already refused redirects.) Every redirect to a file now also needs `fs:file:write` on its target
   (`redirectWriteChecks`). Receipts still name only the first action of a command; listing all of them is open.
   Limits: the target is resolved from the workspace folder even after `cd`; writes made by a program's own flags or
   arguments are not covered by this. A heredoc still adds a junk read of `file://>`.
2. **Test and build approvals.** `--session` approval (`approval_session.go`, `go test` and `go vet` only) and
   project-approved effects such as `dev:go:test` already exist. Make them easy to find, then decide whether build
   and other languages' test runners join them.
3. **Partly done (2026-12-20): refusal text.** Policy denials, boundary refusals and refusals that raise no request
   now say that no person can approve them and there is no command to run, and tell the agent to stop and report.
   Pending and outside-workspace notices already gave the command. Unchanged: the errors `bapsh` returns itself.
   Not offering "carry on with other work": the agent instructions say to stop.
4. **Partly done (2026-12-20): hook tool matching.** Only the exact names in `subagentTools` (`cchook`) now skip the
   broker; any other name containing `agent` or `subagent` is checked, and one with no file target is refused with
   no approval route (add its exact name). Still open: a tool the matcher does not
   recognise and that is not a shell tool is allowed unchecked (the MCP tools gap below).
5. **Less noise.** Command output first with a short receipt (`git log -1` returned about 70 lines). Send the permit
   guidance once per session, not twice on every message.
   (The two copies come from `cchook` and `bapedge plugin`. Either may be absent, so neither can just be removed.
   Sending it on each prompt was added so the first turn has it.)
6. **Measure.** Count approvals per session and how many are accepted unchanged. Frequent safe ones become project
   rules.

**Decided (2026-12-20) and done:** approving a test run covers the whole session by default. `zsp approve <id>` on
`go test` or `go vet` creates the 4 h session rule; `--once` approves only that request. Tests run code the agent
wrote, so this trades some safety for speed. Step 2's other half (build and other languages' test runners) is open.

This review covers one session. Check a few more before changing default policy.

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

**Open decisions and gaps:**

- Should a failed revocation check stop the agent after a grace period? Today it keeps running.
- `bap run` and `bapedge agent` write no receipt of what the sandbox enforced.
- Does a skill's inline shell reach BAP's hooks? If not, remove `skill` from the exempt tools.
- Windows: a killed launcher leaves access entries behind; nothing records or removes them later.
- No process or memory limits on any sandbox.
- A locked file that did not exist before a run can be created on Linux, Windows and Docker; BAP only warns.
- MCP tools with real effects need a policy.
- Unauthenticated control-plane routes and duplicated `jose.go` (BAP-1747).
- BAP usability refusals (NEW-41 in the Jira drafts).
- The whole-repo audit was stopped early: control-plane routes were read; gateway, broker and hooks were not finished.

Tickets: `docs/jira/2026-12-17-status-layers-audit-tickets.md` (NEW-26, NEW-34 to NEW-38), [jira-spiffe.md](jira-spiffe.md), and [bap-identity.md](bap-identity.md).
Design and layer docs: [docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md](docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md), [docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md](docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md).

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

## Remaining work

1. **Verify CI and performance:** check CI (including `test_bap_epic32_agent_auth` and `test-macos`), and re-run the **Performance test** workflow after publishing to verify the new group-commit throughput.
2. **Rebuild & test local dev binary:** Rebuild `bapedge.exe`, restart `bap daemon`, and verify `bap status` shows `SPIFFE ID` and `PROOF KEY`.
3. **Claude Code local settings check (outside workspace):** Run `Select-String -Path "$HOME\.claude\settings.json","$HOME\.claude\settings.local.json" -Pattern 'interceptor|bapedge|disableAllHooks' -ErrorAction SilentlyContinue` in your own terminal if you want to double-check your user-level Claude settings.
4. **Implement Hookless Agent Protection:** Build the MCP proxy + locked launcher mode designed in [docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md](docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md).
5. **High-priority SPIFFE / Security items (from [jira-spiffe.md](jira-spiffe.md) & [bap-identity.md](bap-identity.md)):**
   - Privilege-separate `identityd` (Windows Service / dedicated OS user) + `BAP_PROOFKEY_FILE=off` so boxed agents earn `AssuranceIsolated`.
   - Per-agent instance JWT-SVIDs + bind `ParentProof` to child `public_key`.
   - AWS KMS / HSM `crypto.Signer` for control-plane keys (deferred).
   - Distributed DPoP replay cache for multi-replica `bap-gateway`.
6. **Manual Jira / Housekeeping:** Paste ticket updates into Jira by hand; rotate the old admin token if not already rotated; optionally add a `go.work` at repo root.
