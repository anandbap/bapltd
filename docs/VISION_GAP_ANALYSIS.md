# BAP vision gap analysis and open-source readiness

Reviewed against the working tree on **2026-12-05** (HEAD `8c9eb9b2`, plus the untracked audit-recovery cursor file). This is a code-grounded assessment, not release acceptance. Where it disagrees with an older document, the code and this file win; the older document is being corrected.

> **Update 2026-12-06 (HEAD `88720c95`).** Since the review below, the tree gained: instance-only grants (the workstation key no longer mints or presents grants), a single SPIFFE trust domain (`BAP_TRUST_DOMAIN`, commit `3932d036`), enforcement mode read only from workstation-level config (`30720f98`) with audit mode that never refuses (`53cf8486`), a control-plane-owned permission policy with fleet suggestions and read-only workstations (`09f66950`, `14575988`, `f5f96a00`), shell-wrapper unwrapping, approval notices that lead with the request ID, and the licence and governance files (`4ba35a97`). Scorecard cells and §6 are annotated inline with this date. §7 is new: what to test now and what to build next. Findings in §7 were observed on one workstation and read from the code; **no Go or Python test was run for this update**, because both need a human approval under BAP (see §7.1).

> **Design update 2026-12-06: grants for gateways, permits for the workstation.** The word "grant" now means only the signed, key-bound credential a gateway or resource verifies (ADR-012). The single-use local authorization the workstation broker issues for a command is a **permit** ([Grants and permits](GRANTS_AND_PERMITS.md)). Allow, approve and deny are decided by the signed policy alone; the only code-level limits on automatic permits are syntax the broker cannot see through, interpreters, and effects that publish, delete or leave the machine. Built and committed this day (`6f5fb448`, `0b80e680`, `3bc6ba5c`): local git work and build/test are automatic candidates when their toggles allow them; `bapedge policy test` reports `AUTO-PERMIT`, `NEEDS-APPROVAL` or `DENIED` with the reason, and agents may run its read-only forms; `bapedge zsp authorize` is human-only inside broker-mediated mode. **S2/S3 re-read:** the HMAC-signed SVID (`identity/cryptographic_agent.go`) and the plaintext `principals/<session>.json` (`EnsureSessionPrincipal`) still exist in the code. Under the permit model they are local state integrity, not agent identity: a permit is not a credential and never leaves the machine, so the identity guarantee rests on the gateway grant and the instance key. They are not removed; the baseline rows S2 and S3 should be reworded, not marked done. Stored names (`TaskGrant`, `grant_id`, `zsp grants`) still say "grant" for permits until aliases land.

## 1. The vision, as five testable principles

| # | Principle | Test of "done" |
|---|---|---|
| P1 | **Every agent has its own identity.** No human identity sharing. | An action is attributable to one agent instance, not to the human who launched it. |
| P2 | **Zero standing privileges.** No long-lived credentials. | Nothing an agent holds is useful after its task ends; the agent cannot mint its own authority. |
| P3 | **Every task runs on a grant.** Anything that can touch a protected resource needs one. | The *resource* refuses without a valid, scoped, unexpired grant, whatever the agent does. |
| P4 | **Intent is never authority.** | Prompts, plans, declared intent and self-reports never widen access. Only a signed policy decision does. |
| P5 | **Runtime-agnostic.** VMs, OS, on-prem, cloud, Python programs and coding agents (Claude, opencode, Copilot, agy, Codex). | The same guarantee holds where no vendor hook exists. |

## 2. The layer model (what the code actually implements)

The design answer to P5 is that BAP never assumes the client cooperates. It stacks independent interception points, and each lower layer still works when the layer above is absent. `bapedge status`, `bapedge plugin layers` and `layerStatusLines` in `bap-edge/cmd/layer_observation.go` implement this model:

| Layer | Mechanism | Needs agent cooperation? | Covers |
|---|---|---|---|
| 1 | Native hooks and plugins (Claude Code `PreToolUse`, Copilot, Antigravity, OpenCode, Codex) | Yes: the client must support and approve them | Native tool calls, prompts |
| 2 | BAP MCP server (`bapedge mcp`) | Yes: the client must route calls to it | Structured tool calls through BAP |
| 3 | Terminal interceptor shims (PATH) | Partly: bypassed by absolute paths | Commands resolved from `PATH` |
| 4 | Execution broker and OS boundary (`bapedge exec`, `bapsh`, `bapedge run`) | No, if launched through it | Shell commands, child processes, sandbox |
| 5 | Resource gateway PEP (`bap-gateway`) | **No** | The protected resource itself |

**A layer counts only when it produces evidence.** Status shows `NOT_OBSERVED` until real events arrive from that layer. This is the right instinct and is uncommon in competing products.

### How precedence works

- **Enforcement is deny-wins.** Any layer that sees an operation can refuse it. A lower layer does not need the upper layer's permission, and a missing upper layer never opens the door.
- **Authority comes from the lowest layer the agent cannot talk its way past.** Layers 1 to 3 depend on the agent's runtime. Layer 4 depends on the process being launched through the broker. Only Layer 5 is independent of the agent: the resource checks the grant itself. So "the lowest layer that traps takes precedence" holds for authority, and Layer 5 is the only layer that fully delivers P3.
- **Reporting precedence is the reverse.** For prompt and session evidence, hooks have the highest priority and lower layers fill gaps (see [layered fallback reporting](LAYERED_FALLBACK_REPORTING_DESIGN.md)). Do not confuse the two orderings in documentation. That conflation is the likeliest source of future confusion.

## 3. Scorecard

| Principle | Status | Evidence | Gap |
|---|---|---|---|
| P1 own identity | **Partial** (see the [identity bridge plan](IDENTITY_BRIDGE_PLAN.md)) | Per-agent SPIFFE-shaped principal and Ed25519 signing (`authz/zsp_store.go`); receipts carry `principal/agent-claude-code-…` and a delegation chain; the Python SDK binds a workstation SPIFFE ID. | Each session gets its own Ed25519 key and SVID (`EnsureSessionPrincipal`), but the SVID is HMAC-signed with a local secret, the private key sits in a same-user file, and the agent runs as the same OS user as the human. Where no principal exists, receipts fall back to a type-level label (`spiffe://bap.local/agent/<client>`). Machine ID is `hash(hostname:user)`, not hardware-bound. SPIFFE ID shapes and trust domains are inconsistent across components. ADR-007 (workload identity, managed launch) is still **Proposed** and no provider implements it. Keys are not hardware-held. Same-user hostile processes are out of scope. **Update 2026-12-05:** agents launched through `bapedge identity run` now get a per-instance Ed25519 key held only in the identity service, grants bound to that key, subagent delegation with a parent key proof, subtree revoke, and a gateway `--min-assurance`. See the [after table](IDENTITY_BASELINE_2026-12-05.md). The legacy workstation-key path, the HMAC SVID and the plaintext per-session key file remain for agents launched the old way. |
| P2 zero standing privileges | **Strong locally, partial centrally** | Single-use JIT task grants; the agent cannot run `zsp authorize` for human-gated effects or `dev-override on`; ADR-012 phases 1-4 give short-TTL Ed25519 grants with real JWKS and DPoP-style presenter proof. | Local grants use HMAC with a local authority. The bootstrap credentials (admin token, enrollment OTC, `BAP_SECRET_KEY`) are standing secrets. Signing keys are derived in software, with no KMS or HSM. Development overrides and signed read exemptions are real carve-outs. |
| P3 grant for every task | **Strong at the broker, thin at resources** | Broker and Cedar policy are mature; the gateway verifies and consumes grants; 43/43 local Orders-flow checks pass. | Only traffic *routed* to the gateway is protected. Direct access to a backend, or to anything off the broker path, has no grant gate. The native-runner profile is not yet derived from the grant, so a read-only grant does not automatically become a least-privilege OS sandbox. |
| P4 intent is not authority | **Good, with one naming trap** | Architecture states it as a principle; prompt capture is labelled `self_reported`; MCP reporting is labelled cooperative; policy files are pinned. | `zsp authorize` accepts an "intent envelope". That is a *request*; the signed policy decision is the authority. Docs should say so wherever the envelope appears. Intent-bound grants (ADR-008) are not wired in. |
| P5 runtime-agnostic | **Partial; Windows-first** | Adapters for five coding agents; Python SDK; MCP; shims; gateway is runtime-independent. | Native sandbox evidence exists only on Windows (AppContainer). Linux bubblewrap and macOS Seatbelt are written but not accepted. No Kubernetes, VM-agent, cloud-IAM or generic-workload launcher. Gateway-first is the only truly agnostic path, and it is the least developed adapter surface. |

**Deltas since 2026-12-05:**

- **P1.** The identity harness reports PREVENTED 26 and EXPOSED 3 (S2, S3, S4) on the instance flow ([baseline](IDENTITY_BASELINE_2026-12-05.md)). S4 is probably closed by `3932d036`; not re-run. S2 and S3 stay open. New in-session evidence: this session's receipts carry two identity shapes. Calls that spent a broker grant show `.../workstation/<id>/principal/agent-claude-code-<id>`, and calls without a grant show `.../app/claude-code/instance/<host>-<id>`. So the local broker grant path still uses the legacy per-session principal for an agent not launched through `bapedge identity run`. That is the concrete S2/S3 residue. Treat it as an observation, not a diagnosis.
- **P2.** No change to the standing secrets listed above. Policy changes now reach workstations only as a signed bundle; a workstation has no command that changes policy.
- **P3.** Two things to verify before claiming the toggle table: on the reviewed workstation `go test` was **not** auto-granted (`dev:go:test` needed approval) although the shipped table lists `build-test` as allow. Policy toggles are applied on this machine (see §7.1), so run `bapedge policy test "go test ./..."` in a human terminal to see which rule decides. The same decision-says-allow, grant-path-refuses pattern appeared for `git commit` (§7.1, open bug), so this may be the same defect rather than a policy gap.
- **P4.** Unchanged. Approval notices now start with `HUMAN APPROVAL REQUIRED [req-x]: run 'bapedge zsp approve req-x'`, which is the right way to keep intent from becoming authority.
- **P5.** Unchanged. Layer status on the reviewed machine: hooks observed, MCP, shims and gateway not observed, broker available. Only the Claude Code plugin was Active; Copilot, Antigravity and Codex were Degraded and OpenCode unverified.

**Overall:** the *control model* is coherent and unusually thorough. The *deployable guarantee* is not there yet. [Production readiness](PRODUCTION_READINESS_2026-12-02.md) says **NO-GO**, and this review agrees. Four gates stay open: managed launch with presenter-key custody, release provenance, clean install and recovery, and real IdP and TLS qualification. None needs a redesign. All need integration and qualification work.

## 4. Documentation defects found by this review

1. **Three incompatible "five layer" models.** Code uses hooks, MCP, shims, broker, gateway. `DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md` used hooks, broker, file-integrity pinning, anomaly engine, control plane. `CLI_REFERENCE.md` §2.12 used the second list for the dashboard. Fixed: the code's model is now canonical, and the other list is described as *policy-file protection controls*, not layers.
2. **`ARCHITECTURE.md` was dated 2026-11-14** and said no grant path uses per-instance identity and the grants issued are bearer tokens. ADR-012 (accepted 2026-12-05) changes the control-plane grant to Ed25519/JWKS with presenter binding. ADR-007 and ADR-008 remain proposed. Updated.
3. **`bapedge grant` was undocumented.** Added to the CLI reference. Its subcommands are `present` and `key` (confirmed from the binary: `want present or key`).
4. **Found 2026-12-06.** `ONBOARDING.md` §6 told readers to run `bapedge config set --mode audit` without saying that only workstation-level config can set audit, or that audit now never refuses. Fixed. `CLI_REFERENCE.md` had no entry for `bapcontrolplane policy` or the read-only `bapedge policy`. Added. `IDENTITY_BASELINE_2026-12-05.md` listed I1, I2 and E1 as exposed in one table and as not applicable in the paragraph above it. Reconciled. The pinned instruction files (`CLAUDE.md`, `AGENTS.md`) were not touched.
5. **Unverified wording.** `CLI_REFERENCE.md` documents `bap exec --mode enforce|audit|shadow`. After `30720f98` the resolved mode comes only from trusted locations; whether the per-call flag can still lower it was not checked. Check `internal/config` before repeating that flag in public docs.
6. **Secret in status output.** `bapedge status` printed a dashboard URL with an admin token in its query string. Treat it as a leak into logs and transcripts. Redact it in `status` output and rotate any real token.
7. Several top-level docs (`JIRA_STORIES.md`, `PROJECT_MEMORY.md`, `claude-demo.md`, `docs/PILOT_*`, `docs/BLOG_LAUNCH_ANNOUNCEMENT.md`) are internal and should not ship in a public repo as-is.

## 5. Making BAP marketable

**Positioning.** "Policy-gated coding agents" is a crowded story. The defensible one follows from P3 and P5: **an open grant standard that any resource can enforce, plus adapters that work when the agent refuses to cooperate.** ADR-012 already moves that way with JWT grants, a real JWKS, RFC 8414 metadata, AuthZEN and DPoP. Lead with it.

**What a buyer needs to see, in order:**

1. **A 5-minute reproducible proof.** An agent with *no* hook still cannot read a protected resource, and a hooked agent is denied for the same reason. You have the pieces (`start_grant_demo`, Orders fixture). Make it one command on a clean machine, on Linux and macOS as well as Windows.
2. **Linux first-class.** Most CI, agent hosts and cloud workloads run Linux. Accept the bubblewrap path natively and make it the reference platform. Windows-only is a pilot ceiling.
3. **Generic workload story (P5).** A container or sidecar launcher, a Kubernetes admission or workload-identity example, and one cloud (AWS IAM/OIDC) example. This is where "any agent, VM, on-prem, cloud" becomes real instead of a claim.
4. **Instance identity (ADR-007).** This is the fix for P1 and the line between "per tool" and "per agent". It is the highest-value engineering item.
5. **Compliance mapping.** SOC 2 and ISO 27001 control mapping, plus an audit export (OCSF or OpenTelemetry). Buyers ask for this before they ask about architecture.
6. **Honest claims.** Your docs already refuse to over-claim, and the capability-claims checker enforces it. Keep that. It is a differentiator in a market full of inflated claims.

**Reduce friction:** fewer binaries (seven today) behind one installer, signed releases, a Homebrew/winget/apt path, and a single `bap quickstart`. A 25k-agent scaling test exists; publish its method and result.

## 6. Can you open-source quickly?

**Yes. A credible first release is days to a couple of weeks of cleanup, not months of new code.** Do it in this order.

### Blockers (do before the repo goes public)

| Item | Finding | Action |
|---|---|---|
| License | **Done 2026-12-05 (`4ba35a97`):** `LICENSE`, `NOTICE`, `SECURITY.md` and `CONTRIBUTING.md` exist at the repo root. *(Original finding: no `LICENSE` file.)* | Still open: SPDX headers, and a CLA or DCO decision. |
| Secret history | `.gitignore` covers keys, certs and `.env`, and no key files are tracked now. But the repo has 575 commits and 5 tracked binaries or artifacts, and history was not scanned. | Run `gitleaks` or `trufflehog` on the full history. Rotate anything found. If history is messy, publish a **squashed fresh history** and keep the private repo. |
| Local identifiers | 19 non-doc tracked files hardcode `C:\Users\User` or `pyprj`. **2026-12-05:** docs and usage text cleaned; the count of remaining non-doc files was not redone. | Replace with relative paths or env vars; recount. |
| Binaries | `bap-edge/ltd-agent-darwin` is **still tracked** (confirmed 2026-12-06); `dist/` and `build/` exist locally. | Remove from the tree and build in CI with provenance. |
| Internal docs | See §4 item 7. Also `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` carry BAP-governance text for *your* workspace. | Move internal docs to a private repo. Keep the agent-instruction files only as documented examples. |
| Module names | `module bap-edge`, `bap-controlplane`, `bap-gateway` (also `cchook`, `copilot`) are **still unnamespaced** (confirmed 2026-12-06). | Rename to `github.com/<org>/bap/...` before anyone imports them; renaming later breaks users. |
| Name | "BAP" is generic and collides with other products. | Do a trademark and search check before launch. |

### Choose the open-source boundary

- **Recommended: open core.** Open `bap-edge`, `bap-gateway`, the Python SDK, adapters and the grant spec (ADR-012), all Apache-2.0. Keep the multi-tenant control plane, fleet admin, SSO, SIEM export and the managed service as the commercial layer.
- Why: adoption comes from the edge, the gateway and the standard. Revenue comes from governance at fleet scale. A fully open control plane gives hyperscalers a free path to host it.
- Use a CLA or DCO from day one, so you keep the right to relicense the commercial parts.

### Be explicit about maturity

Label the first release **alpha: Windows pilot candidate**, and copy the production verdict and "what exists and where it stops" into the README. The project's existing honesty is an asset. Do not tag 1.0 until the four release gates in the readiness report close.

### Suggested sequence

1. Week 1: licence and governance files, history scan, path and binary cleanup, internal-doc split, module rename, CI that builds and tests on Linux and Windows.
2. Week 2: one-command demo (the grant demo, proving "no hook, still denied"), README that leads with the P1-P5 table and the layer model, signed release artifacts.
3. Then: Linux native acceptance, instance identity (ADR-007), the container or Kubernetes launcher.

## 7. Test now, build next (2026-12-06)

### 7.1 State of the reviewed workstation

Observed with `bapedge status` and native read-only tools; nothing here is a test result.

| Item | Observed |
|---|---|
| Enforcement | `ENFORCE`, from the state config. The repo `bap-config.json` asked for audit and was ignored (the intended behaviour of `30720f98`). |
| Daemon / control plane | Daemon v1.14.10, control plane on Render reported as matched. **Enrollment out of sync**: the control plane has no record of this workstation (restart or database reset). Auto-remediation failed and needs a one-time code (`bap register <code>`) or `bap login --force`. Sessions are bounded and audited locally only, and uploads queue. |
| Layers | Hooks observed. MCP, shims and gateway not observed. Broker available, OS-wide enforcement not attested. |
| Plugins | Claude Code active. Copilot, Antigravity and Codex degraded, OpenCode unverified. |
| Policy | Cache v2, governance tier 1. The signed toggles are applied: a human terminal ran `bapedge policy test "git commit -m x"` and got `ALLOW git:commit:write rule=allow-git-local`. An agent could not run `bapedge policy` itself, because the hook's `bapedge` argument filter rejects it (`unexpected argument "policy"`). |
| **Fixed 2026-12-06 (was: commit asks despite ALLOW)** | Policy says allow, but `git commit` from the agent was refused with `HumanApprovalRequired: git:commit:write has no usable grant and is not granted automatically (... exceeds granted task scope: git:commit:write not in granted scopes [fs:file:write])`, raising `req-41708470`. `git add` in the same session, also labelled `git:commit:write`, got its own auto-grant. Same result with the message in a file (`-F`), so quoting is not the cause. Cause (found 2026-12-06): `automaticGitInspection` in `batch_authorization.go` is a whitelist of git subcommands for automatic batch grants and did not include `commit`, so a commit was never an automatic candidate and fell back to the old grant check and a human approval. Fix: a `commit` case that accepts only `-m/--message`, `-a`, `-s`, `-q`, `--allow-empty` and rejects `--amend`, `--no-verify`, `-F`, `--author`, `--date`, `git -c`; the per-check policy re-check still decides allow versus approve. Tests: `TestAutomaticBatchCommit`, `TestAutomaticBatchCommitWithLiveEditGrant`. Repro: make a native edit, then immediately `git commit` through `bapedge exec`; then retry after the 600 s edit grant expires. |
| Tests | Not run. `go test` needs a human approval here (`dev:go:test`), as do Python and Node scripts. Passing counts in commit messages (for example `scripts/check_launchers.sh: 35 passed`) are the authors' claims. |
| Working tree | Seven unstaged plugin manifests under `plugins/`. The Claude `hooks.json` diff drops the `PostToolUseFailure` hook, and the Codex `plugin.json` diff drops fields such as `displayName`, `publisher` and `entrypoint`. Looks like regeneration, not an intended change. Not reverted; confirm before committing. |

### 7.2 What can be tested comfortably

**By an agent under BAP, no approval:** `bapedge status`, `git status/log/diff`, reading and searching files, and native Edit/Write inside the workspace (bounded edit grants). That covers doc work, code reading and layer-status checks, not test runs.

**By a developer in their own terminal (approval or interpreter needed), cheapest first:**

1. `go test -C bap-edge ./internal/authz` (policy, tiers, ceilings, wrapper unwrapping). Targeted: `-run "Assignment|Quoted|Variable"`, `-run BAP936`, `-run TestE2E_`.
2. `go test -C bap-edge ./internal/mcp ./internal/trustdomain` and `go test -C bap-edge ./cmd -run "TestExecAssignmentPrefix|Config"` (mode resolution).
3. `bash scripts/check_launchers.sh` (launcher consumption of `--server`).
4. `python tests/test_permission_toggles.py` (control plane writes, edge reads, no token on the edge).
5. `python tests/test_bap_install_mode.py` (audit only for portable installs).
6. `python scripts/identity_demo.py --json identity-results.json` (needs Go and `cryptography`; the identity harness, the best single read on P1 and P3). Add `--strict` only when you expect every row green.
7. `node tests/test_v3_permissions.cjs` (the "What needs approval" switches).
8. A portable audit install (`bap_install.py --portable --mode audit`) to see `shadow_deny` records without touching the global install. Then check that a repo `bap-config.json` asking for audit does not change `bap status`.

**Manual checks worth doing once:** `bapedge policy test "git checkout x && git push"` and `bapedge policy test "go test ./..."` on a build that has the subcommand; a refusal loop, to see the STOP notice at 3 and the halt at 5 (`DenialWarnAfter`, `DenialHaltAfter`); `bash -c "git checkout x && git push"` stays gated.

**Not testable yet:** Linux and macOS native sandboxes, Kubernetes or cloud-IAM launchers, KMS-held keys, real IdP and TLS qualification. These are the open readiness gates.

### 7.3 What to build next

In order. Items 1 and 2 are operational and cheap; 3 to 5 close principle gaps; 6 to 9 are release work from §5 and §6.

1. **Re-enroll and flush.** Restore enrollment and drain the queued uploads, so central reporting, signed policy and the toggles are actually in force. Without it the policy work of the last week is untested on this machine.
2. **Done 2026-12-06: fix the permit path for allowed actions.** (Original item:) `git commit` is `ALLOW` by policy but the hook refuses it when an edit-class grant is live (§7.1). Auto-mint must fall through to a fresh batch grant when an existing grant's scope does not cover the action. Add a regression test: native edit, then `git commit` through the broker, no approval expected. Then re-check `go test` against `build-test`; it showed the same symptom and the doc and behaviour disagree.
3. **Local permit state integrity (was S2, S3).** Permits are local, not credentials, so this is no longer an agent-identity gap. Done 2026-12-06: per-session private keys are no longer written to disk. Open: the workstation secret (`zsp/pepper.key`) is readable by code running as the same user, and permit records and SVIDs are HMACs of it. Closing that needs the signer to run as a different OS user or in hardware; encrypting the file for the same user, or switching to asymmetric signatures verified on the same machine, would not. The identity guarantee now rests on gateway grants and the instance key.
4. **Gateway-first adapter (L5).** Layers 2, 3 and 5 are not observed on the reviewed machine, and L5 is the only layer that fully delivers P3 and P5. Ship one resource example that refuses with no hook at all.
5. **Intent-bound grants (ADR-008)** and a least-privilege sandbox derived from the grant, so a read-only grant becomes a read-only OS profile.
6. **Open-source blockers still open:** remove `bap-edge/ltd-agent-darwin`; namespace the five Go modules; run `gitleaks` or `trufflehog` over the full history; recount hardcoded local paths; trademark check on the name.
7. **Linux first-class and a one-command proof** of "no hook, still denied", on Linux and Windows.
8. **Plugin generation.** Find what rewrote the seven `plugins/` manifests and make the generator reproducible, so a regeneration cannot silently drop a hook.
9. **Status hygiene.** Redact the admin token in the `status` dashboard URL; make the repo-file-ignored message the default for `ONBOARDING` readers; add an audit-mode banner in `status` so a shadow install is never mistaken for enforcement.

## 8. Method and limits

Read: `ARCHITECTURE.md`, `README.md`, `docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md`, `docs/PRODUCTION_READINESS_2026-12-02.md`, ADR-007/008/012 headers, `docs/CLI_REFERENCE.md` structure, the layer code in `bap-edge/cmd/layer_observation.go`, `cmd/plugin.go` and `cmd/cli_tools.go`, and the live `bapedge help` output. File inventory and `.gitignore` were checked with `git ls-files`.

Not done: no tests were run, no history secret scan, no line-by-line audit of the broker, gateway or policy code, no legal or trademark review. The scorecard is a reading of the docs, command surface and code structure. Treat each "Strong" as "designed and tested in fixtures", not "qualified".
