# BAP vision gap analysis and open-source readiness

Reviewed against the working tree on **2026-12-05** (HEAD `8c9eb9b2`, plus the untracked audit-recovery cursor file). This is a code-grounded assessment, not release acceptance. Where it disagrees with an older document, the code and this file win; the older document is being corrected.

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

**Overall:** the *control model* is coherent and unusually thorough. The *deployable guarantee* is not there yet. [Production readiness](PRODUCTION_READINESS_2026-12-02.md) says **NO-GO**, and this review agrees. Four gates stay open: managed launch with presenter-key custody, release provenance, clean install and recovery, and real IdP and TLS qualification. None needs a redesign. All need integration and qualification work.

## 4. Documentation defects found by this review

1. **Three incompatible "five layer" models.** Code uses hooks, MCP, shims, broker, gateway. `DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md` used hooks, broker, file-integrity pinning, anomaly engine, control plane. `CLI_REFERENCE.md` §2.12 used the second list for the dashboard. Fixed: the code's model is now canonical, and the other list is described as *policy-file protection controls*, not layers.
2. **`ARCHITECTURE.md` was dated 2026-11-14** and said no grant path uses per-instance identity and the grants issued are bearer tokens. ADR-012 (accepted 2026-12-05) changes the control-plane grant to Ed25519/JWKS with presenter binding. ADR-007 and ADR-008 remain proposed. Updated.
3. **`bapedge grant` was undocumented.** Added to the CLI reference. Its subcommands are `present` and `key` (confirmed from the binary: `want present or key`).
4. Several top-level docs (`JIRA_STORIES.md`, `PROJECT_MEMORY.md`, `claude-demo.md`, `docs/PILOT_*`, `docs/BLOG_LAUNCH_ANNOUNCEMENT.md`) are internal and should not ship in a public repo as-is.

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
| License | **No `LICENSE` file.** `pyproject.toml` says Apache-2.0 but Go modules and the repo root are unlicensed, so legally nobody may use it. | Add Apache-2.0 `LICENSE` and `NOTICE`; add SPDX headers; add a `SECURITY.md` and `CONTRIBUTING.md`. |
| Secret history | `.gitignore` covers keys, certs and `.env`, and no key files are tracked now. But the repo has 575 commits and 5 tracked binaries or artifacts, and history was not scanned. | Run `gitleaks` or `trufflehog` on the full history. Rotate anything found. If history is messy, publish a **squashed fresh history** and keep the private repo. |
| Local identifiers | 19 non-doc tracked files hardcode `C:\Users\User` or `pyprj`. | Replace with relative paths or env vars. |
| Binaries | `bap-edge/ltd-agent-darwin` is a tracked binary; `dist/` and `build/` exist locally. | Remove from the tree and build in CI with provenance. |
| Internal docs | See §4 item 4. Also `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` carry BAP-governance text for *your* workspace. | Move internal docs to a private repo. Keep the agent-instruction files only as documented examples. |
| Module names | `module bap-edge`, `bap-controlplane`, `bap-gateway` are unnamespaced. | Rename to `github.com/<org>/bap/...` before anyone imports them; renaming later breaks users. |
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

## 7. Method and limits

Read: `ARCHITECTURE.md`, `README.md`, `docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md`, `docs/PRODUCTION_READINESS_2026-12-02.md`, ADR-007/008/012 headers, `docs/CLI_REFERENCE.md` structure, the layer code in `bap-edge/cmd/layer_observation.go`, `cmd/plugin.go` and `cmd/cli_tools.go`, and the live `bapedge help` output. File inventory and `.gitignore` were checked with `git ls-files`.

Not done: no tests were run, no history secret scan, no line-by-line audit of the broker, gateway or policy code, no legal or trademark review. The scorecard is a reading of the docs, command surface and code structure. Treat each "Strong" as "designed and tested in fixtures", not "qualified".
