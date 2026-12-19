# Pending work: where things stand (updated 2026-12-19)

## 2026-12-19: sandbox hardening (BAP-1744 to BAP-1747) - uncommitted, NOT compiled or tested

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
(`icacls <path> /reset` reconnects one). `cchook` passes too, and `bap-edge` compiles for Linux and macOS. Still unchecked: `gofmt`, a real agent run
in the sandbox, and the Linux and macOS tests themselves (CI). Step 1 below is done except `gofmt`.

**Do next, in order:**

1. Verify (`go vet ./...` in `bap-edge` passed on Windows 2026-12-19): in your terminal
   `bapedge zsp approve req-0239859d --session`, then `go test` in `bap-edge`, vet and test in `bap-controlplane`, plus `GOOS=linux` and `GOOS=darwin` vet. Run `gofmt -l`.
2. Rebuild `dist/bapedge-dev.exe` and try a real agent in the Windows sandbox; time the permission changes on this repo.
3. Commit, push, and watch Linux and macOS CI (escape tests). The macOS service denies need a real Mac.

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

## Local commits not pushed (branch `develop`)

Check with `git log origin/develop..develop --oneline` (includes `96dcf835`, `8d7c962c`, `273b3490`, `d15756ac`, plus earlier `08482a0f`, `e152508c`, `e0cf7f7f`).

## Remaining work

1. **Push & verify CI:** Run `git push origin develop` when ready, watch CI (including `test_bap_epic32_agent_auth` and `test-macos`), and re-run the **Performance test** workflow after publishing to verify the new group-commit throughput.
2. **Rebuild & test local dev binary:** Rebuild `bapedge.exe`, restart `bap daemon`, and verify `bap status` shows `SPIFFE ID` and `PROOF KEY`.
3. **Claude Code local settings check (outside workspace):** Run `Select-String -Path "$HOME\.claude\settings.json","$HOME\.claude\settings.local.json" -Pattern 'interceptor|bapedge|disableAllHooks' -ErrorAction SilentlyContinue` in your own terminal if you want to double-check your user-level Claude settings.
4. **Implement Hookless Agent Protection:** Build the MCP proxy + locked launcher mode designed in [docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md](docs/DESIGN_HOOKLESS_AGENT_PROTECTION.md).
5. **High-priority SPIFFE / Security items (from [jira-spiffe.md](jira-spiffe.md) & [bap-identity.md](bap-identity.md)):**
   - Privilege-separate `identityd` (Windows Service / dedicated OS user) + `BAP_PROOFKEY_FILE=off` so boxed agents earn `AssuranceIsolated`.
   - Per-agent instance JWT-SVIDs + bind `ParentProof` to child `public_key`.
   - AWS KMS / HSM `crypto.Signer` for control-plane keys (deferred).
   - Distributed DPoP replay cache for multi-replica `bap-gateway`.
6. **Manual Jira / Housekeeping:** Paste ticket updates into Jira by hand; rotate the old admin token if not already rotated; optionally add a `go.work` at repo root.
