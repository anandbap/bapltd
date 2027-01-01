# BAP: requirements reverse-engineered from the code

Source: branch `develop` at `23fe092f` (product version 1.15.25), updated on 2026-12-20 to `5191e3b6` (version 1.15.26) for what those commits changed: agent identity and roles, broker rules, refusal text and the roles page. The rest, including the dead-code appendix, was not rescanned. Derived from code, not from existing docs.
Excluded: `.claude/worktrees`, `dist`, build output.

**How to read the confidence marks.** Statements without a mark come from reading the code. **[NAMES]** means inferred from declarations, comments or test names without reading the body. **[UNVERIFIED]** means the claim could not be confirmed. Nothing here was built or executed.

## Module list

| # | Module | Language | What it is |
|---|--------|----------|------------|
| 1 | Product overview and shared concepts | - | Actors, trust model, identifiers, decision flow |
| 2 | Cedar policy | Cedar | The signed rules every enforcement point evaluates |
| 3 | `bap-edge` (`bapedge`) | Go | Workstation daemon, execution broker, hooks, ZSP, confinement |
| 4 | `cchook`, `copilot` | Go | Claude Code and Copilot hook binaries |
| 5 | `bap-controlplane` | Go | Central server, dashboard, DB proxy |
| 6 | `bap-gateway`, `envoy` | Go, Python, YAML | Resource-side enforcement points |
| 7 | `bap` Python package and launchers | Python, PowerShell, sh | Install, launch, doctor, review |
| 8 | `python-agent` SDK | Python | Client SDK for custom agents |
| 9 | Agent runtime integration configs | JSON, JS | Per-runtime hook and MCP wiring |
| 10 | Packaging, CI, deployment | PowerShell, sh, YAML | Intune, Jamf, deb, PyPI server, Docker, Render, GitHub Actions |
| 11 | `scripts`, root scripts, demos | Python, PowerShell, sh | Build, release, checks, demos |
| 12 | `perf`, `tests` | Go, Python | Load generator and test suites |
| A | Dead and excess code | | |
| B | Where code and docs disagree, stubs, gaps | | |

---

## 1. Product overview and shared concepts

### 1.1 Purpose

BAP governs what an AI coding agent may do on a developer's machine and at the services it calls. The rules:

- An agent holds no standing privilege. Each effect (read, write, run, push, call) needs a short-lived grant, obtained by the broker from signed policy or from a human.
- Decisions are about effects (canonical `action` + `resource`), not about command text alone.
- The stated intent or prompt is recorded and classified but never grants authority.
- It does not depend on one agent product. Claude Code, Codex, Antigravity/Gemini, Copilot, OpenCode, Cursor and custom SDK agents are wired in through hooks, plugins, MCP or a restricted shell.
- Any layer may be missing; the others still enforce.

### 1.2 Actors and enforcement points

| Actor | Role |
|---|---|
| Developer | Enrolls the workstation, approves pending requests in their own terminal |
| Agent | Untrusted. Never holds keys and may not approve its own requests |
| Administrator | Publishes policy, creates agent roles, approves programs, revokes |
| `bapedge` | Local decision point and execution broker (section 3) |
| Hook binaries and plugins | Intercept the agent's native tool calls (sections 3, 4, 9) |
| Control plane | Identity issuer, grant issuer, policy distributor, audit sink (section 5) |
| Gateway, Envoy adapter, DB proxy | Enforce grants at the resource (sections 5, 6) |

### 1.3 Identifiers

SPIFFE IDs are built only by package `spiffeid` (identical copies in edge and control plane). `TD` is the single trust domain (`BAP_TRUST_DOMAIN`).

| ID | Names |
|---|---|
| `spiffe://TD/ca` | issuing authority |
| `spiffe://TD/workstation/W` | enrolled workstation |
| `spiffe://TD/workstation/W/session/S` | session on a workstation |
| `spiffe://TD/workstation/W/principal/P` | agent principal (canonical) |
| `spiffe://TD/principal/P` | older short principal form, still read |
| `spiffe://TD/agent/C` | agent client type |
| `spiffe://TD/app/A/instance/I` | registered application instance |
| `spiffe://TD/role/R/session/S` | one run of an agent that assumed role R |

A path holds only letters, digits, `.`, `-` and `_` (SPIFFE-ID standard). Any other value is rewritten with a digest, so it cannot add a segment or share an ID.

### 1.4 Grant wire format (`jose/grant.go`)

A grant is a JWT access token (RFC 9068), bound to a key with DPoP (RFC 9449, `cnf.jkt`).

- `authorization_details` (RFC 9396) entries of type `urn:bap:operation:v1`: `locations`, `actions`, `identifier`, `limits{max_uses}`, `resource_limits`, `use_budgets[]{jti,max_uses}`, `policy_version`, `caveats`.
- The issuer refuses positive `limits.max_amount` values on new and delegated grants. Zero or omission means no amount limit. BAP does not enforce transaction amounts.
- Private claim `urn:bap:claims`: `token_use`, `authority_epoch`, `agent_id`, `app_id`, `instance_id`, `spiffe_id`, `binary_hash`, `containment`, user fields, lineage (`parent_grant_id`, `root_grant_id`, `lineage[]`, `depth`), `instance`, `host`, `assurance` (`label`, `process`, `isolated`, `attested`).
- `act` (RFC 8693) carries the delegation chain; `status` points at a Token Status List entry.
- JOSE is implemented with the standard library only (JWS with EdDSA and ES256, HTTP message signatures).

Edge-local ZSP grants are different: signed with a local PEP HMAC secret and stored on disk (section 3.4).

### 1.5 Decision flow

1. The agent attempts a tool call; a hook or the broker receives it.
2. The command is classified and decomposed into `action` + `resource` pairs.
3. Cedar invariants are evaluated (section 2). A deny is final.
4. The permission policy assigns a tier: allow, approve or deny (section 3.4).
5. Allow: a short grant is minted and consumed. Approve: a pending request `req-...` is filed and a human approves it from a real terminal. Deny: refused.
6. The decision is written to a hash-chained local log and sent to the control plane.

In `audit` mode step 5 does not block: would-be refusals are recorded as `shadow_deny`. Some floors still apply **[UNVERIFIED]**.

## 2. Cedar policy

### 2.1 Files

`bap-edge/policy.cedar` is byte-identical at the repo root, `bap/`, `bap/launchers/`, `cchook/` and `copilot/`. `.claude/hooks/policy.cedar` differs. `schema.json` sits beside it. The permission tiers are a separate file, `bap-edge/internal/authz/default_permission_policy.json`.

### 2.2 Request shape

Principal `Agent::"Local"`, action `Execute`, resource `Command::"CLI"`, context `{executable, full_command, executable_class, escapes_workspace, action_type}`.

### 2.3 Rules

1. Permit a large executable allow-list (including `python`, `node`, `bash`, `powershell`, `cmd`, `git`, `gh`, `npm`, `rm`) or executable classes toolchain, shell builtin, script runtime, expression, filesystem, system utility.
2. Forbid write, delete or tamper actions that escape the workspace.
3. Forbid, by substring match on the command: network tools (curl, wget, netcat variants, ssh, socat, PowerShell web cmdlets except to Ollama on `localhost:11434`), socket and HTTP library names, the metadata address `169.254.169.254`, encoded PowerShell, credential dumping, turning off Defender, recursive delete, `~/.aws`, `.ssh`, `.env` files (listing is allowed), and killing or deleting BAP binaries.
4. Permit `HTTP:Post` when `resource.tenant_id` is `corp-org` or `corp-internal`.
5. Forbid installers: `msiexec`, `*.msi`, `setup.exe`, `install.exe`, winget/choco/scoop install.
6. Forbid public package registries for Maven/Gradle, pip (`--extra-index-url`, http index) and npm/yarn/pnpm.
7. Forbid canary tokens.

Limit: substring rules are broad (false positives) and can be evaded by respelling. The stronger control is effect classification plus sandboxing.

### 2.4 Distribution and integrity

The control plane versions and signs policy bundles; the edge caches them, verifies the signature against a key pinned at enrollment, and fails closed on tamper or a missing file (sections 3.7, 5).

## 3. `bap-edge` (`bapedge`)

### 3.1 Purpose

The workstation component: decides, brokers execution, contains processes, records evidence, and talks to the control plane. Go; dependencies `cedar-go`, `mvdan.cc/sh`, `x/term`.

### 3.2 CLI

One multi-call binary. Invoked as `sh`/`bash` it is the box shell; under an installed program name it is a confine link; as `bap-hook-adapter` it is the plugin adapter (any error exits 2, which blocks); a name containing `mcp` starts the MCP server.

| Group | Commands |
|---|---|
| Daemon | `start`, `stop`, `restart`, `status`, `daemon`, `doctor`, `heal`, `version` |
| Enrollment | `login`, `logout`/`deregister`, `register`, `onboarding`, `client ...`, `identity`, `ensure-enrolled` |
| Execution | `exec`, `bapsh`/`shell`, `check`/`authorize`, `run` |
| Authority | `zsp`, `grant`, `delegate`/`subagent`, `stepup`, `trust`/`untrust`/`permissions`, `policy`, `policy-setting`, `dev-override` |
| Agent launch | `claude`, `codex`, `antigravity`/`agy`, `copilot`, `opencode`, `agent`, `learn`, `egress` |
| Integration | `plugin`, `adapter`, `managed`, `mcp`, `session-start`, `session-end`, `session-telemetry`, `watch` |
| Defence | `pin`, `scan`, `shield`, `antibypass`, `rollback`, `sweep` |
| Evidence | `why`/`explain`, `history`, `review`/`sessions`, `recommend`, `verify-log`, `sync`, `showcase` |

The usage text omits some of these (`watch`, `identity`, `agent`, `delegate`, `session-*`, `policy`, `managed`).

### 3.3 Execution broker (`bapedge exec`, `cmd/exec.go`)

Requirement: every shell command goes through one broker that decides first, then runs.

- Flags: `--policy`, `--json`, `--raw`, `--timeout` (default 30 min, max 24 h), `--progress`, `--source`, `--session-id`, `--server`, `--mode enforce|audit` (audit needs a signed danger grant; an admin lock overrides), `--decision-only`/`--check-only`, `--cmd-b64`, `--shell auto|bapsh|bash|sh|zsh|cmd|powershell|pwsh` (an explicit shell never falls back), `--shell-hint`, `--prompt`, `--skill`, `--verify-pins`, `--stepup-decision`, `--caller-binary`, `--caller-hash`, `--tool`, `--target`, `--consume`, `--tool-use-id`, `--tool-input-sha256`, `--tool-outcome`, `--reporting-layer broker|hook|shim`, `--audit-log`.
- Caller lineage comes from the parent process and its binary hash; the source is inferred from it.
- Returns a receipt: id, SPIFFE identity, delegation, policy hash, grant id, sandbox profile, process tree, and an observation per defence layer (1 hooks, 2 broker, 3 content pinning, 4 risk engine, 5 gateway).
- A session risk score (LOW to CRITICAL) and a denial breaker act on repeated violations.
- Strict grammar for a wrapped call, `bapedge exec [--shell S] [--shell-hint H] "<command>"`: text the outer shell would rewrite, and nested broker calls, are refused. `cchook/broker_exec.go` duplicates this grammar.
- `check` is decision-only, so the action runs exactly once, natively.

`bapsh` (`internal/bapsh`) is the restricted shell: parse with `mvdan.cc/sh`, authorize each call through ZSP, then delegate to the platform shell.

### 3.4 Zero Standing Privileges (`internal/authz`)

**Classification.** `ClassifyCommand` maps PowerShell, POSIX and CMD spellings to a canonical program and an action class (read, write, delete, exec, admin). `Decompose` produces `action`/`resource` pairs, including pipelines; `git config` writes are gated like push.

**Permission policy** (`default_permission_policy.json`, signed overrides from the control plane):

- Default tier is `approve`. Deny wins over approve, approve over allow.
- Deny: `credential:*`, `secrets:*`, secret managers, `gh secret/auth/ssh-key`.
- Approve, never auto-approved: `*:delete`, `*:drop`, `*:admin`, git push / remote / config, network egress.
- Approve: discarding local work, interpreters, package install/run/exec, unknown programs.
- Allow: workspace inspection and edits, local git, fetch/pull from a named remote, build and test.
- Ceilings: default 1 use / 300 s, 200 mints per session; class `inspection` 10 uses / 300 s; class `workspace_edit` 25 uses / 600 s. A mixed grant takes the strictest limit.
- Wildcards are narrowed only to read actions (`repo:*` to `repo:read`, `fs:*` to `fs:read`).

**User-facing toggles** (same list in the control plane): `git-local`, `git-sync`, `git-rewrite`, `git-push`, `workspace-edit`, `build-test`, `interpreters`, `network-egress`, plus a command deny list. Presets: `balanced`, `developer`, `push-only`, `strict`.

**Task authorization** (`zsp_engine.go`, `AuthorizeTaskEnvelope`): requires a signing secret; verifies the agent SVID is bound to a human owner; verifies the envelope signature; checks Cedar "non-reliance" invariants; high-risk actions require out-of-band human delegation; narrows resources to the workspace; evaluates tiers; clamps uses and TTL; signs `grant-HHMMSS-hex` with the PEP HMAC key. `ConsumeTaskGrant` / `CheckTaskGrant` spend it under a cross-process file lock in the ZSP state directory.

**Batch auto-grant** (`batch_authorization.go`): a command batch gets one exact-match single-use grant only if every effect is allowed. Unsafe syntax (backticks, `$`, newlines, parentheses outside quotes) falls back to manual. Interpreters are never automatic. A batch is never half allowed.

**Redirects:** every redirect that writes a file also needs `fs:file:write` on its target, whatever program it is attached to, so a read permit cannot fill a file. Joining streams (`2>&1`) and null or standard stream devices need none. A receipt still names only the first action of a command.

**Reads outside the workspace:** a file-read tool needs no permit for one file in a sibling project or a dependency cache. Search tools, credential and key file names, BAP state and all writes are unchanged.

**No-effect tools:** tool discovery (`ToolSearch`) and an exact list of tools that change only the agent's own window or loaded text (skills, task lists, questions, withdrawing its own task card) need no permit, unless the machine requires permits for reads.

**Pending approvals** (`pending_approval.go`): an approve-tier request is persisted and de-duplicated; `bapedge zsp approve <id>` requires a real terminal and a one-time code and re-checks the reviewed snapshot. Approving `go test` or `go vet` covers that command in that folder for the rest of the session (4 h); `--once` covers only the one request. Everything else is approved one at a time.

**Refusals nobody can approve** (policy denial, boundary refusal, a refusal that raised no request) say so: there is no command to run, and the agent is told to stop and report.

**Remembered approvals** ("Approval Coach"): a signed rule for one exact command, shell and workspace with script files pinned by SHA-256; no variables, pipes or chains; never for publish, delete, admin, egress, hard denies or outside the workspace; 7 days by default, 30 max; a later deny removes it. `approval_session.go` adds session-scoped rules.

**Always allowed at zero privilege:** single `bapedge zsp`, `status`, `why`, and `policy show|test` commands.

**Commands:** `zsp init | status | inbox | authorize | check | approvals | approve | deny | autoapprove on|off|status | coach | policy-sign | revoke | playback`. MCP is an integration surface; agents are told not to request permits through it.

Edge rejects old local permits. Request a new permit after upgrade. Each permit binds its session, principal, parent, permissions and remaining uses to a signature. A child shares its parent's budget and cannot outlive it or use broader permissions. Revoking the parent stops the child.

An explicit session claim requires a live owner in the caller's process tree. Restart the agent after a crash. If process listing fails, restore access first. In a plain terminal clear `BAP_SESSION_ID` and `LTD_SESSION_ID` and omit `--session-id`.

**Human-only commands** (`authz.HumanOnlyBAPCommand`, refused by the hook from command text): among others `zsp authorize|request|approve|deny|inbox|policy-sign`, `zsp autoapprove on`, `pin add|update|scan|unpin|clear|reset`, `scan --fix`, `trust`, `dev-override`, `login`, `register`, and policy changes. Several also refuse to run inside an agent session (`refuseAgentContext`: the broker marker, or descent from a registered agent process): `zsp authorize`, `approve`, `deny`, `inbox`, `autoapprove on`, `heal`, the changing `pin` commands, `scan --fix`, and the policy re-pin and workspace-policy write in `doctor` and `sync`. An agent that escapes its own process tree is not covered. With `BAP_ZSP_AUTO_GRANTS=0` the developer runs `zsp authorize` for the agent. The `cchook` interceptor still lets a standalone `zsp authorize` through; the command itself refuses it.

**Delegation:** `delegate mint | run | status|tree` creates child grants that only narrow, passed by environment (`BAP_GRANT_TOKEN`, `BAP_PARENT_GRANT_ID`, `BAP_DELEGATION_LINEAGE`, `BAP_DELEGATION_DEPTH`).

### 3.5 Containment

| Mechanism | Where | What it does |
|---|---|---|
| Restricted token + job object | `sandbox/sandbox_windows.go` | `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`; job kills children on close. Removes privileges, not file access |
| AppContainer | `appcontainer/` | Kernel boundary without admin rights; only the ACL-granted workspace is reachable |
| AgentBox (bubblewrap, Linux) | `capability/agentbox.go` | Used by `bapedge agent`; only BAP sockets leave the box |
| Capability profile | `capability/profile.go` | Writable and readable dirs, allowed hosts, env allow-list, masked credential paths; secret-looking env names are refused; immutable deny hosts |
| Egress proxy | `egress/` | Only route out; allow-list by destination (`host` or `*.host[:port]`); unix socket or loopback relay |

`bapedge agent [options] -- COMMAND` registers an instance and runs the command inside an OS sandbox. `learn` and `egress allow` turn observed blocks into reviewable proposals; nothing changes policy by itself. Package registries can be forced with `BAP_NEXUS_{MAVEN,NPM,PYPI}_URL`.

`internal/managed` is an interface for platform-managed launch with no implementation and no caller.

### 3.6 Identity and enrollment

- `login`: OIDC device flow (RFC 8628) via control-plane `/api/v1/auth/oidc/*`. `register`: one-time code enrollment at `/api/v1/agents/register`. `logout` deregisters and purges credential files.
- `proofkey` holds the workstation proof-of-possession key; agents ask `bapedge` to sign. `secretstore` tries the OS credential store, then an environment variable, then a file.
- `identityd` (`identity serve|run|spawn|whoami|grant|svid|mcp|present`): a loopback service where each agent instance has its own in-memory key. The caller of a connection is found from the OS connection table; callers from another account are refused. It gives "process" assurance, not isolation.
  - A remembered process is identified by PID and start time, rechecked at attribution, so a reused PID inherits nothing. A Windows parent younger than its child and a Linux connection held by two processes are refused.
  - Inside a bubblewrap box the one process the box was started to run may use the box's identity; its children, detached processes and nested namespaces may not.
  - A workload rule (`--workload`: definition plus executable path, hash or container) gives each matching process its own instance. Outside a named container, rules never match interpreters.
  - When an agent exits the service ends its instance (`/api/v1/instances/end`, proven with the instance key) and its grants are revoked; a parent waits for a running subagent. It gives up after 5 failed tries.
  - `identity run|spawn` may omit `--definition` when approval is required; the admin's approval then names the role. An agent session is `spiffe://TD/role/<name>/session/<random>`.
- State lives in the state directory (`BAP_STATE_DIR`): `credentials.json`, `config.json`, `session.json`, `audit.jsonl`, `risk_state.json`, `policy/`, `zsp/`.

### 3.7 Configuration, policy cache and locks

- Control plane URL resolution: administrator lock, then environment (`BAP_SERVER_URL`, `BAP_CONTROL_PLANE_URL`), then saved config; `bootstrap.go` does the cascade and policy sync. A time-boxed "break glass" override exists for a locked URL.
- `policystore`: pins the control plane's signing key at enrollment; a pinned machine accepts only signed bundles from `/api/v1/policy/sync`; atomic writes; kill switch; offline falls back to the cache.
- Danger options (anything that loosens enforcement: audit mode, disabling hooks, skipping TLS verification, and so on) work only with a signed, time-limited, per-machine grant from the pinned control plane. `-tags devoverride` builds are the exception.
- `dev-override on|off` is interactive and human only.
- Build tags select audit linking, dev override and headless step-up (`pkg/version`).

### 3.8 Hooks and plugins (`cmd/plugin.go`)

`bapedge plugin list|status|install|verify|uninstall|adapter|layers` for `claude`, `copilot`, `antigravity`, `opencode`, `codex`, `all`.

- Events: SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, Stop, SessionEnd.
- `verify` sends a benign and a sensitive synthetic PreToolUse and expects allow then deny.
- Duplicate callbacks (native plugin plus standalone hook) are de-duplicated by tool-use id.
- `managed install|uninstall|verify` writes administrator-level hook config (Linux, Windows; Claude, Codex, Copilot). `status` checks that every registered hook command resolves.

### 3.9 Sessions, daemon and telemetry

- `session-start` checks revocation (exit 2 if revoked), registers at `/api/v1/sessions/start`, writes `.bap-session.json` and starts a watcher; `watch` monitors the agent process, heartbeats, reports prompts and ends the session.
- `daemon` serves local `/api/v1/daemon/{status,event,attach,detach,stop}`, heartbeats the control plane, polls revocations and flushes the spool.
- Audit: JSON lines, each entry SHA-256 linked to the previous, written under an `O_EXCL` lock; entries are removed locally only after the server confirms ingestion with a valid chain (`BAP_RETAIN_LOCAL` keeps them). `sync/hello` and `sync/result` let the control plane demand a sweep. `verify-log` checks the chain.
- Telemetry is filtered by privacy rules (`httptransport/privacy.go`, `BAP_TELEMETRY_CONTENT`, signed prompt-capture mode).
- `history` replays a per-session timeline; `discovery` reports bounded metadata (never credentials, arguments or environments) to `/api/v1/discovery/shadow-it/scan`.
- `stepup request|status|list` uses `/api/v1/escalation/*`.

### 3.10 MCP server (`internal/mcp`)

Tools: `bap_execute`, `bap_explain_policy`, `bap_status`, `bap_write_file`, `bap_read_file`, `bap_edit_file`, `bap_list_dir`, `bap_request_task_grant`, `bap_zsp_status`.

### 3.11 Defence features

| Feature | Behaviour |
|---|---|
| `pinning` (`pin list|verify|update|add|scan|unpin|clear|reset`) | SHA-256 manifest of skills, prompts, MCP manifests and scripts, scoped per agent; drift of a pinned file fails closed on enrolled machines, which also require a valid nonempty manifest. `exec` never re-pins. `pin scan` adds new pins and leaves a changed one alone; `pin update <id or path>` accepts a change. Launchers run `pin scan`, then `pin update` on only the files they wrote. `doctor` and `sync` re-pin `policy.cedar` only for a person. `scan --fix` pins unpinned assets by folder name, or by path when the name is taken |
| `fim` | Checks hooks and managed config integrity; local quarantine marker |
| `snapshot` (`rollback`) | Records files before a mutating action for restore |
| `scanner` (`scan`) | Workspace findings by severity |
| `shield` (`shield scan|plant-canary|check-canary`) | Credential discovery, canary tokens; output redaction for keys and tokens |
| `antibypass` (`antibypass check|status`) | Detects unmediated subshells, raw sockets, proxy evasion |
| `adapters` | Canonical activity events; Cursor writes `.cursorrules` and `.cursor/mcp.json`; Gemini writes `GEMINI.md`; browser guard checks navigation and uploads **[NAMES]** |

## 4. `cchook` and `copilot` (hook binaries)

### 4.1 `cchook` (the `interceptor` binary, mostly `interceptor.go`)

**Input:** hook JSON on stdin (Claude Code, Codex, Antigravity, Copilot shapes), BOM stripped; `--event` and `--decision-style` override. Empty or invalid input is denied.

**Output:** a decision in the client's schema (`hookSpecificOutput.permissionDecision`, plus top-level `approve`/`block` for Claude variants).

**Events:**

- PostToolUse(Failure): record outcome, print `{}`.
- SessionStart: check kill switch and local state, register the session, start a detached watcher on the root agent process.
- SessionEnd: remove local markers at once, tear down remotely in the background.
- Stop and UserPromptSubmit: record the response or prompt; prompts are classified locally and stored per session.

**PreToolUse, in order:**

1. Refuse if the session is revoked (local marker, cached state, then a bounded server query).
2. If hooks are disabled (prompt-only mode), still refuse credential access, tampering with BAP assets and mutation outside the workspace; allow the rest.
3. File tools: protected assets (unless dev override), credential paths, then writes outside the workspace (step-up or session trust can allow).
4. No command: file tools and web fetch go to the broker; inspection tools are checked; only exact subagent tool names skip the broker (their own calls are checked one by one); other non-shell tools are allowed with a note that they were not checked; an empty shell call is denied.
5. Shell commands: refuse self-recommendation and mode switching; parse a broker wrapper; apply built-in pre-checks (credentials, network exfiltration, and others).
6. Call `bapedge check --source S --session-id ID --json --cmd-b64 B --reporting-layer hook` with caller binary, hash and prompt, and translate the answer.

**Finding `bapedge`:** home and Program Files, then the hook's own directory, then `PATH`; developer builds also look in the repo's build output.

**Trust scopes:** once, session, project, global.

**Managed mode** (`interceptor managed-hook --client claude|codex|copilot`): configuration only from `managed-hook.json` beside the executable; `bapedge` only from that absolute path; all `BAP_*`/`LTD_*` variables removed; any error or timeout denies; Claude and Codex shell calls are rewritten to run through `bapedge exec --shell bapsh` (`managed-exec`); otherwise it denies or stays silent so the client's own prompts apply.

**Also:** an evidence spool for MCP tool observations, and a privacy filter that redacts secrets and prompt or command text before upload.

### 4.2 `copilot` (`copilot-interceptor`)

A wrapper, not a hook. Takes a command from arguments or stdin JSON (`command`, `cmd`, `CommandLine`, `tool_input`, `args`), finds `bapedge` (or `ltd-agent`), runs `exec --source copilot --session-id ... --json`, prints the output, and exits 1 with a "stop, do not work around" message on denial. It passes the command as one argument to `exec`.

## 5. `bap-controlplane` (central authority)

Go 1.27 module. Storage is SQLite through the pure-Go `modernc.org/sqlite` (builds with `CGO_ENABLED=0`). Policy engine is `cedar-go`.

**Binaries**

| Binary | Source | Role |
|---|---|---|
| `bapcontrolplane` | `cmd/server` | HTTP(S) API plus embedded web dashboard |
| dashboard | `cmd/dashboard` | Standalone HTTPS dashboard (default :8444) that proxies `/api/` to a control plane, with optional mTLS client certificate |
| `dbproxy` | `cmd/dbproxy` | PostgreSQL proxy (default `:6432`) for certificate logins |

**Depends on:** its own `pkg/jose`, `pkg/types`, `pkg/workloadproto`; the Cedar policy and schema files from `bap-edge/`. No Go imports of other BAP modules.

### 5.1 Server lifecycle and configuration

- CLI: `start` (alias `serve`, `run`, or bare flags), `stop`, `status [--json]`, `restart`, `enable`, `policy (show|set|preset|reset|suggest)`, `version`. Detached mode re-executes itself with `start --fg` and writes a PID file (`.bapstate/bap-controlplane.pid`, plus `./bap-controlplane.pid`).
- Flags include `--port` (8080, or `$PORT`/`$BAP_PORT`), `--mode prod|dev` (default prod; `--mode` wins over `$BAP_MODE`, then `$BAP_ENVIRONMENT`), `--db`, `--secret`, `--admin-token`, `--allow-remote-admin`, `--ttl` (grant minutes, 30), `--policy`, `--schema`, `--trust-domain` (`bap.internal`), `--tls`/`--https`/`--tls-auto`/`--tls-cert`/`--tls-key`, `--transport observe|require-hybrid`, `--durable`, `--initialize-authority`, `--policy-max-age`, `--min-edge-version`, `--pilot-roster`, `--allowed-origins`, `--demo-mode`, `--oidc-*`. `--enable-simulated-endpoints` is accepted and ignored.
- The control plane reads its admin credential from the flag, `BAP_ADMIN_TOKEN` or its service directory. If none exists it creates one there. It never searches the parent directory. Generated credentials and TLS files live in `bap/controlplane/private` under the service account's OS configuration directory. Portable installations use a separate directory per installation.
- Production refuses private key paths inside Git worktrees. Re-enroll with a valid Ed25519 public key. Failed credential issuance fails enrollment. Untyped legacy credentials expire no later than 2027-01-31 00:00 UTC. New self-service workstations receive no default permissions. Assign an approved role and grant rules. Federation scopes a grant to the approved operation.
- A fresh production install enforces grant rules. With no matching rule or approved access, requests are refused. Production refuses disabled rules unless the service verifies a signed exception. To upgrade an existing install, set `BAP_ENFORCE_GRANT_RULES=true`: the server turns enforcement on at start and keeps the stored rules, then you add what is missing in the console. The console warns while rules are off.
- `bapcontrolplane rules-exception --key <file> --until <RFC3339>` makes the signing key if needed (outside any Git checkout) and prints the two values below.
- For a temporary exception set `BAP_RULES_ADMIN_PUBLIC_KEY` to the standard base64 Ed25519 public key and `BAP_RULES_EXCEPTION` to `bap:rules-off:v1:<RFC3339 expiry>.<signature>`. Use whole seconds. The administrator signs the exact text before the dot. Encode the signature as unpadded base64url. Keep the private key outside the service. Expiry blocks new grants even without a restart.
- MCP checks both user subject and email when issuing a code, exchanging it and checking a token. Revocation takes effect at the next check. Missing session authority also blocks access.
- Policy bundle, tier reads, current Cedar, validation, governance simulation, prompt analysis, gateway status, endpoint layers and MDM profile, managed status and chain checks require an admin viewer or authenticated workstation. The tier write still requires admin access. PEP simulation also requires demo mode. PEP status checks the gateway health endpoint and reports HTTP 503 when it cannot verify health.
- Public entry points are health probes for monitoring, discovery metadata and public verification keys for trust setup, revocations and signed status lists for checking authority, sign-in pages and static UI assets for loading the client. Enrollment, OAuth and approval exchanges validate their own proofs. The route table in `internal/api/route_access_test.go` lists the caller for each route.
- Signing secret: `$BAP_SECRET_KEY`; random and ephemeral if unset. A published demo secret string is refused.
- **Production rules:** durable state is forced on; an explicit offline policy age is required; `production_config.go` requires `BAP_SECRET_KEY`, `BAP_POLICY_SIGNING_SEED` and `BAP_WORKLOAD_ISSUER_KEY`; the DB path must be absolute and not in-memory. `BAP_EPHEMERAL_AUTHORITY=acknowledged` lets a host without a persistent disk start a new authority (used by the Render free tier).
- Production requires an explicit `--policy` file with at least one valid Cedar rule. It refuses startup on read or parse errors. Only development searches nearby paths when the flag is omitted. Development serves a deny-all policy if loading fails.
- TLS: uses `controlplane-cert.pem`/`-key.pem` if present, else generates a self-signed pair and writes it to the working directory. `require-hybrid` demands TLS 1.3 with a hybrid post-quantum group, refuses TLS termination in front, and audits refused handshakes.
- HTTP read and write timeouts are 10 s.

### 5.2 Authentication of callers

| Caller | Credential | Guard |
|---|---|---|
| Administrator | admin bearer token (header or dashboard cookie) | `requireAdminAuth`; loopback only unless `--allow-remote-admin` |
| Admin viewer (read) | same, plus single-use stream ticket in `?ticket=` on `/stream` routes | `requireAdminViewer` |
| Gateway / DB proxy | `X-BAP-Gateway-Token` = `$BAP_GATEWAY_TOKEN` (constant-time compare), or admin | `requireGatewayOrAdmin` |
| Enrolled workstation | workstation credential JWT; if key-bound (`cnf.jkt`) every request also needs a proof header (RFC 9449 shape, deliberately not `DPoP`) | `requireHostProof`, `requireSessionIdentity` |
| Agent instance | DPoP proof signed by the instance key | `instanceForProof`, `proveKey` |
| Write approver | OIDC Authorization Code + PKCE, HttpOnly session cookie; needs a role/group (`BAP_OIDC_APPROVER_ROLE`), optional MFA | write-approval routes |

- Missing admin configuration gives 503, no credential 401, wrong credential 403. Repeated wrong credentials from one address get 429 with `Retry-After`; a correct credential is never throttled.

### 5.3 Enrollment and identity

- **One-time code (OTC):** admin pre-registers an agent (`/api/v1/agents/pre-register`); the workstation consumes the code once (`/api/v1/agents/register[-edge]`). Optional minimum client version gives `426 UPGRADE_REQUIRED`. Binary hash is checked (`attestation.VerifyBinaryImage`). In dev mode an admin can request a code at `/api/v1/auth/otc/dev-request`.
- **OIDC device flow:** `/device` portal, `/api/v1/auth/oidc/{config,device-code,device-token,device-verify}`, providers Entra, Okta, generic, plus Google and GitHub social login (`/api/v1/auth/callback/*`). In production social login needs `BAP_OIDC_ALLOWED_DOMAINS` or `BAP_ALLOW_OPEN_SOCIAL_LOGIN=true`. The device confirmation is tied to the confirming browser with a cookie.
- One physical workstation stays one persistent registry entry across logins (matched by proof key or host+user). Workstations stay enrolled until `deregister`/admin action; ephemeral session agents are purged when idle. Revoked agents are never pruned.
- **Agent instances** (`internal/instances`): one instance = one process tree of one agent, with its own key. Instances form a tree (max depth enforced); revoking one revokes its subtree and its grants. Assurance levels are ordered and capped at what the server will vouch for. Persisted to SQLite when attached.
  - `POST /api/v1/instances/register` (subagent: the parent key must also prove), `/instances/grants`, `/instances/status`, `/instances/revoke` (admin), `GET /instances`.
- **Program approval** (`policy/agent_approvals.go`): an admin first creates a role (name, allowed workstations, optional parent role; `/api/v1/admin/agent-roles`). Only a workstation a role allows may ask, and a request for no such role is not recorded. An approval says one code fingerprint may use one role, so changed code is a new request. Only an admin decides: approve for up to 30 days, or block (`/api/v1/admin/agent-approvals`, or the `/agents` page). The refusal text `agent approval required` is a protocol string: `bapedge` runs the program anyway, without an identity.
  - Approval is always required. There is no setting that turns it off; `approve_agents` in stored settings is ignored.
  - A sandboxed agent is approved by the program inside the sandbox, never by the sandbox.
  - A role's name is the `agent_type` that grant rules give permissions to.
  - A caller that names no role gets the only one that trusts it and approves its code; several is a refusal.
  - A block beats an approval. Role conditions are rechecked at every grant and SVID, for the instance and every instance above it, so blocking a parent's role also stops its subagents.
  - Deleting a role removes its approvals. At most 500 approval requests are kept.
  - The fingerprint is reported by the identity service, so a process holding the workstation credential can report any.
  - **Trusted network** (`grant_rules.host_trust`: `enforce`, `networks`, `proxies`): with enforce on, enrollment (`/agents/register`, device-token) and every host call (`hostFromBearer`) are refused unless the connection comes from a listed CIDR range. The address is the real connection's; behind a load balancer only an address listed in `proxies` is believed, and then the nearest `X-Forwarded-For` hop that is not itself a proxy. A reported `ip_address` is never used. Enforce needs at least one network. Off by default, so the GitHub-OAuth test setup keeps working. Edited on `/agents`. This is the stand-in for device certificates (mTLS); the key-bound host credential (`X-BAP-Host-Proof`) already works behind a proxy. Not built: an assurance label per workstation.
- **SPIFFE:** IDs `spiffe://<trust-domain>/app/{app}/instance/{instance}`. JWT-SVIDs at `/api/v1/svid/jwt` (ES256 default, also EdDSA, ML-DSA-65) with keys separate from grant keys; bundle at `/.well-known/spiffe-bundle.json`. External SPIFFE bundles (`BAP_FEDERATED_SPIFFE_BUNDLES`) allow a SPIRE JWT-SVID to be exchanged for a grant.

### 5.4 Grants (bounded authority tokens)

- Signed JWT access tokens (RFC 9068), EdDSA by default, ML-DSA-65 optional (`BAP_GRANT_SIG`, `BAP_WORKSTATION_SIG`; never silently falls back). Issuer key derived from the secret under its own label; `BAP_PREVIOUS_SECRET_KEY` keeps old public keys published during rotation.
- Claims (`authz.GrantClaims`): `jti, sub, iss, aud, iat, exp, app_id, instance_id, spiffe_id, binary_hash, cnf_jkt, session_id, action, resource, constraints, policy_version, scopes, user_email, department, groups, auth_mode, containment, assurance, instance, parent_instance, resource_limits, use_budgets`, and lineage (`parent_grant_id, root_grant_id, lineage, depth, caveats`).
- Workstation login credentials last one year; execution grants use the server TTL. Each run has a random **authority epoch**: execution grants from an earlier run are refused because their use counts were not kept.
- **Every grant belongs to an agent instance.** A grant bound only to the workstation key is refused (`issueGrant` returns 403 when no instance modifier is passed).
- Issue checks: session record is live and owned by the requester; fleet not frozen (kill switch); binary hash unchanged; parent grant (if any) valid, not revoked, child is a subset in scopes/resource/action with the same audience (`PrivilegeEscalationBlocked`); grant rules allow it.
- Resource matching: exact unless the grant ends in `*`; dot segments (including percent-encoded) make any non-exact match unsafe; `*` action or universal resource needs `*` scopes; a `credential://` resource needs an explicit `credential://` or `*` scope. A grant with no use limit is single-use; parent and children share one use budget.
- Standards endpoints: `/.well-known/oauth-authorization-server`, `/.well-known/jwks.json` (also `/api/v1/auth/jwks`), `POST /oauth2/token` (RFC 8693; grant request if `authorization_details` carries a BAP operation, else SaaS credential exchange), `POST /oauth2/introspect` (RFC 7662; `bap_use=true` verifies the DPoP proof and spends a use atomically), `/oauth2/status/{epoch}` (Token Status List, 1 bit per grant), `/.well-known/authzen-configuration` and `POST /access/v1/evaluation` (AuthZEN 1.0).
- DPoP proofs are replay-checked by `jti` in a two-generation cache; accepted from 5 s before `iat` for the DPoP window.
- Other grant routes: `/api/v1/grants/{acquire,delegate,revoke}`; revocation cascades to descendants; expired lineage is pruned after a 5-minute skew margin.
- **`/api/v1/grants/acquire` cannot succeed** (see appendix A).

### 5.5 Policy authority

- Holds Cedar policy + schema and serves signed bundles: `/api/v1/policy/{bundle,sync,pubkey,tier}`. Version is a monotonic counter persisted with settings; clients reject a lower version.
- Bundles are Ed25519-signed per asset. The canonical signed payload covers kill switch, tier, strictness, ZSP read exemption, permission tiers, prompt-capture mode and the asset ID, so a bundle cannot be edited locally or replayed to another machine. It must be rebuilt byte-for-byte by `bap-edge/internal/policystore` (and `cchook` for danger grants).
- Key: `policy-signing.key` (0600) in the service credential directory, or `BAP_POLICY_SIGNING_SEED`. Rotation (`/api/v1/admin/policy/rotate-key`) signs a link from old to new key; enrolled machines follow the chain.
- Edit and deploy: `/api/v1/policies/cedar/{current,validate,simulate,deploy}`; deploy refuses to overwrite a newer version. Per-risk-tier bundles are supported.
- Fleet and per-asset settings (`/api/v1/admin/policy/settings`): ZSP read exemption, prompt capture (`required` default), per-machine overrides keyed by hardware asset ID, only for enrolled machines.
- **Permission toggles:** named rule groups set to `allow | approve | deny`, with presets; credential, secret, policy and governance rules are deliberately not toggleable. Encoded as sorted `id:tier` pairs. A **command deny list** travels as `cmd.<program>: deny`; presets and resets never lift it.
- **Danger zone:** per-machine, time-limited options that loosen enforcement (e.g. audit mode, disabling hooks), each a signed grant bound to `BAP_PUBLIC_URL`. Without that variable none can be issued.
- **Grant rules** (`grant_rules.go`, `grant_cedar.go`): admin rules "agent type may do operation on resource", compiled to Cedar permits, plus optional admin Cedar where `forbid` wins. When enforcement is on, anything unmatched is refused. Rules only narrow.
- **Recommendations:** a workstation reports a blocked call it believes benign; admin approval adds the canonical effect (for example `dev:go:test`) to that machine's signed policy. Only local dev-loop effect classes are approvable; network, database, interpreter effects never are. The edge enforces the same rule.
- **Suggestions** (`/api/v1/admin/policy/suggestions?days=7`): read-only analysis of which toggle costs approvals and which was in use before blocks. A person applies changes.

### 5.6 Sessions, audit, activity

- Session API: `/api/v1/sessions/{start,resume,heartbeat,end,prompt,response,transcript,history,revoke,prompt/analyze}`, `GET /sessions[/{id}]`, principals at `/api/v1/principals`. Ownership of an unknown session ID is reserved atomically so two machines cannot mix events. Resume never reopens a stopped or revoked session; recovery restores reporting only, never authority.
- Sessions can be frozen or stopped (with descendants); users can be revoked and restored.
- Prompt analysis is a heuristic risk signal only, never authorization.
- Audit: `POST /api/v1/audit/ingest`; a SHA-256 hash chain (`audit.Store`, v2 binds ownership), deduplicated on retry, recent events in RAM (`BAP_AUDIT_MEM_LIMIT`) with SQLite behind. `/api/v1/control/chain/verify`, `/audit/events`, `/audit/risky-events`.
- The same logical action is logged by several layers, so counts collapse them into one call with one outcome (`calls_summary.go`, `session/coverage.go` arbitration: highest-precedence layer is primary, others corroborate). Coverage shows a layer as observed or silent, never as compliant.
- Activity API (`/api/activity/*` and identical `/api/v1/activity/*`): live, summary, intents, business-units, topology, stream (SSE), ingest, deviation, categories, lineage.
- Two-way audit sync: `/api/v1/audit/sync/{hello,result}` and `/api/v1/admin/sync/{request,status}`; a directive can only ask a machine to upload what it already holds.
- Export: the hash-chained log as JSON lines or CEF (`/api/v1/audit/export`), checked offline with `bap-verify-audit`. Delivery to one SIEM (Splunk HEC or syslog over TLS), without command text or prompts.
- Privacy: telemetry is metadata only by default; redacted content needs operator opt-in (`BAP_TELEMETRY_CONTENT`); prompt capture is controlled only by the admin policy setting.
- **Durability:** with `--durable`, the whole authority state is checkpointed with new ledger links in one SQLite transaction before the response is released (group commit). Single replica only; a generation compare fences a second writer. The checkpoint excludes signing material.

### 5.7 Admin, governance, and other surfaces

- Kill switches: `/api/v1/control/kill-switch` (fleet), `/control/agent/{kill,revoke}`, `/sessions/revoke`, `/agents/revoke`, `/apps/revoke`; quarantine `/control/quarantine`; idle sweep `/control/sweep`; `GET /control/revocations`.
- Human-in-the-loop escalations (`/api/v1/escalation/{request,resolve,requests,{id}}`): risk rating, per-workstation duplicate suppression and attempt limits; resolution is admin only and records that the shared token names no person.
- Degraded-session write approval (ADR-011, `/write-approvals`, `BAP_ENFORCE_DEGRADED_WRITE_APPROVAL`): an unapproved degraded write needs a request digest and a matching single-use human approval before the grant is consumed.
- Governance proposals (`/api/v1/governance/*`): immutable proposals, child remediation proposals, lifecycle state machine, no self-approval, admin actions, orphan reconciliation, simulation, timeline.
- Intent attestation (`/api/v1/intent/{attest,verify,{id}}`): detects environment drift and destructive-action drift. Session prompts are classified by `session.ClassifyIntent` (rule set `bap-intent-rules-v1`, `internal/session/intent.go`).
- SaaS token binding (`/api/v1/saas/tokens*`): tokens bound to a live attested session; rejections audited. Token exchange is `/oauth2/token` only; `/api/v1/sts/tokens` lists bindings and permits.
- Shadow-IT discovery (`/api/v1/discovery/shadow-it/*`): findings for unmanaged MCP configs, secrets in environment and `.env` files, unsupervised agent processes; metadata only; disposition workflow and fleet scan epoch.
- Endpoint posture (`/api/v1/endpoint/*`): 5-layer definition per OS, compliance evaluation, Intune/Jamf MDM profile generation, step-up challenge verified by Ed25519 signature, offline capability classification.
- PEP views (`/api/v1/pep/{status,simulate}`), pilot coverage against an operator roster (`/api/v1/pilot/coverage`), onboarding probe (`/api/v1/onboarding/probe`).
- UI: `/dashboard`, `/dashboard/v2|v3` (`v1` and `legacy` redirect), `/agents`; `/inspector*` redirect to the cockpit. Static files embedded from `internal/dashboardui/web` and `internal/api/{web,agents_ui}`.
- **Roles page (`/agents`):** roles, approval requests, grant rules, rule suggestions, running agents (with kill) and recent calls; data from `/api/v1/admin/agents/overview` with the admin token. The v3 dashboard links to it as **Roles & approvals**; both share the look and the signed-in token. The standalone dashboard forwards `/agents` on its own port. Grant rules can also be edited in the dashboard's admin tab. **Enroll a laptop** issues a one-time code for a person's email, valid 15 minutes, 1 hour or 24 hours, with the `bapedge register` command to send them.

### 5.8 Managed workload path (`/api/v1/managed/*`)

A second, stricter issuer (`internal/workload`, protocol `pkg/workloadproto`) for managed agents:

- Admin: approve an agent definition version (immutable; withdraw revokes its instances), enroll/disable hosts, delegate, set resource policy, enroll resource-server receipt keys, approve a decision, end instances, revoke grants.
- Workload: `challenge` → `register` → `renew` → `authorize`; also `pubkey`, `status`, `events`, `evidence/reconcile`.
- `internal/authority` is pure decision logic: versioned typed intent, delegation and policy layers that must all permit, tightest limit wins, canonical resource form `scheme://authority/segment...`, approvals bind to the exact scope digest.
- `internal/resourceguard` is the resource-side enforcement library: use count, idempotency, business mutation, receipt and outbox commit in one transaction of the resource's database; an identical retry returns the stored receipt.
- `internal/evidence` reconciles issuer and resource event streams into one account per decision.
- State: SQLite; signing key `BAP_WORKLOAD_ISSUER_KEY` (base64 Ed25519 seed).

### 5.9 Database access

- Off unless `BAP_DB_CA_DIR` is set. A separate CA issues short-lived client certificates for `postgres://<server>/<role>` from a CSR (`/api/v1/instances/db-certificate`); only the public key is taken. Wildcards and admin roles are refused, a grant rule must name the operation, and nothing is issued with rule enforcement off.
- `dbproxy` accepts those certificates and connects to PostgreSQL over the local socket (peer auth, so there is no database password). Every `-check` (2 s) it posts open sessions and statements to `/api/v1/db/sessions` and closes those the answer refuses; a malformed answer is an error.

### 5.10 Parts that are simulations or not wired

- `internal/attestation/tpm.go`: TPM 2.0 quote is a **simulation**, used only by its test.
- `internal/sandbox`: "Landlock" and "eBPF" objects are in-memory models, not kernel features.

---

## 6. `bap-gateway` and `envoy` (enforcement at the resource)

### 6.1 `bapgateway`: reverse-proxy policy enforcement point

Go, standard library only. **Depends on:** the control plane over HTTP (JWKS, RFC 8414 metadata, introspection, status list, audit ingest). Its `internal/jose` is a byte-identical copy of the control plane's and edge's.

**CLI:** `start|serve`, `stop`, `status`, `restart`, `enable`, `import-openapi`, `fake-model`, `version`. PID file in `$BAP_STATE_DIR` or `~/bin/.bapstate`.
**Flags:** `--port` (9090), `--controlplane` (`http://localhost:8080`), `--host`, `--demo`, `--audience` (required, unique), `--issuer`, `--issuer-jwks`, `--public-url` (required), `--tls-cert/--tls-key`, `--transport observe|require-hybrid`, `--min-assurance label|process|isolated|attested`, `--secret`, `--consume` (default true), `--apis`, `--backend-url`.
Plain HTTP requires a loopback listener. Other listeners need a TLS certificate and private key. Protected calls require a local audit write before dispatch. The gateway creates the audit file with mode 0600 and records the handler status after dispatch.

**Verification of each request** (`grantverify.go`):
1. `Authorization: DPoP <grant>`; none gives 401 with `WWW-Authenticate` (RFC 9449/9728) and a "rogue agent" audit event.
2. Signature from the issuer JWKS (never a shared secret; unknown `kid` refreshes at most every 30 s), then `iss`, `aud`, `exp`, `nbf`.
3. DPoP proof against `cnf.jkt`, replay-checked (two-generation cache; full cache gives an overload response).
4. Requests with a body or destination header also need an RFC 9421 message signature by the same key over method, target URI, Authorization and `Content-Digest`.
5. Minimum assurance; a grant with none counts as `label`; an unknown requirement refuses everything.
6. Action and resource are derived **only from method and path** (or the `--apis` table), never from client hint headers. All `x-bap-verified-*` headers from the client are dropped.
7. Use: with `--consume`, RFC 7662 introspection with `bap_use` spends it centrally, sending a length-prefixed digest of method, path, query, content headers and body (size-limited; too large is 413). Offline mode refuses constrained or ancestor-budget grants, checks the status list (unfetchable = refused) and allows each grant once per process.
8. Session ID mismatch is refused. Verified identity headers are injected, and the outcome is audited with the backend's status.

**Protected surfaces**
- `--apis file.json`: `{"apis":[{name,url,token_env,token_header,actions:{action:["METHOD /path/*"]}}]}`. `*` is one segment. Unmatched is refused. Non-canonical paths (dot segments, double slashes, encoded characters, backslashes, `;`) are refused. Reserved prefixes: `api`, `aws`, `egress`, `health`, `.well-known`. Publishes `/.well-known/bap-apis` and `/.well-known/bap-operation`.
- `import-openapi`: builds that file from OpenAPI 3 or Swagger 2 JSON with actions like `orders.read|create|update|delete|refund`; skipped operations are reported and unreachable.
- `--aws file.json` (ADR-018): read-only S3 through AWS token trust. The control plane publishes a second issuer at `/cloud` and issues role tokens only to the gateway, under `cloud.token` rules with grant rules enforced. See [CLOUD_ACCESS.md](CLOUD_ACCESS.md).
- `--backend-url`: one explicit backend that must itself require `BAP_BACKEND_TOKEN`. Exclusive with `--apis`.
- **Egress guard** (`/api/v1/egress[/proxy]`, `/egress/`): target from `X-BAP-Target-URL`, `?target=` or the URL. Service comes from the host and tenant from the address (GitHub owner, S3 bucket, Slack webhook workspace; Google Workspace recognised). Client headers never set the tenant, except `x-amz-expected-bucket-owner`. Tenant must be in `BAP_APPROVED_TENANTS` or the defaults. Targets that cannot be judged are refused.
- **GitHub egress:** with `BAP_GITHUB_TOKEN[_FILE]`, the gateway calls api.github.com with its own token after spending the grant; only allow-listed headers pass; calls that create or transfer repositories under a body-named owner are refused.
- **Credential exchange** (`/api/v1/egress/exchange`): refused with 501. BAP issues no credential for another service, and no grant is used. Planned cloud access: [ADR-018](adr/ADR-018-Cloud-Access-Through-Token-Trust.md).
- The sample financial and banking routes are available only with `--demo`.
- `fake-model`: canned Anthropic-style `/v1/messages` and `/count_tokens` on a unix socket (no TCP, no credential), for tests of contained agents.

**Config discovery:** `BAP_SERVER_URL`/`BAP_CONTROL_PLANE_URL`, `BAP_GATEWAY_PORT`/`PORT`, `$BAP_CONFIG` or `bap-config.json`.

### 6.2 Envoy integration

- The control plane serves `/api/v1/auth/envoy` for Envoy's HTTP `ext_authz`. Called with the path appended to the prefix, it authorizes that forwarded request; called exactly, it trusts `X-Original-*` set by the gateway. Non-read methods need `X-BAP-Request-Digest`, which Envoy does not send, so **writes through Envoy are refused**.
- Returns `X-BAP-Decision`, `X-BAP-Verified-{Workload,Host,App,Lineage,Root-Agent}`, `X-BAP-Containment`.
- `envoy/envoy.yaml`: listener :10000, path normalisation and escaped-slash rejection, `failure_mode_allow: false`, 0.5 s timeout, gateway token substituted by `run_envoy_podman.sh`. As shipped, the backend cluster points at the control plane itself (:8080), a demo wiring.
- `envoy/standard_protocol/`: a separate, BAP-import-free DPoP + ext_authz verifier on :9091 (`dpop_verifier.go`) with its own `envoy.yaml`, showing that only standard protocols are needed. Driven by `scripts/envoy_standard_demo.py` **[NAMES]**.

## 7. `bap` Python package and launchers

### 7.1 Purpose

Distribution. `pip install bap-ltd` (version in `pyproject.toml`, no dependencies) puts `bap`, `bapedge`, `bap-install`, `bap-launch` and `bap-doctor` on PATH and ships the Go binaries under `bap/bin/<os>-<arch>/`.

### 7.2 `bap` CLI (`bap/cli.py`)

`help`, `version`, `install`, `setup`, `claude`, `codex`, `agy`/`antigravity`, `history`, `review`/`sessions`, `uninstall`/`remove`, `login`, `logout`, `launch`, `doctor`, `exec`/`run`, `daemon`, `status`, `pin`. Most edge commands are passed to `bapedge`; `bapedge` is a thin proxy to the installed binary. Agent commands run the launcher for the current OS (`.ps1`/`.bat` on Windows, `.sh` elsewhere).

### 7.3 Installer (`bap/bap_install.py`)

- Options: `--dir`, `--roaming`, `--portable` (self-contained, no global changes), `--workspace`, `--workspace-hooks` (opt-in project-local hook files), `--clean-workspace`, `--no-rebuild`, `--server` (defaults to a hosted control plane), `--system`, `--offline`, `--no-path`, `--no-startup`, `--require-release-manifest`, `--mode enforce|audit` (audit only with `--portable`), `--non-interactive`, `--uninstall`, `--debug`.
- Steps: place binaries, write config and mode, configure Claude, Codex and other agent hooks, install native plugins, verify the control plane handshake, register logon startup (`bap_startup.py`, no admin), add PATH, write Git Bash shims (mintty needs `winpty`).
- Uninstall restores original agent hook files.
- `bap_release.py` checks a release hash manifest; its own docstring says a hash manifest is not a publisher signature.

### 7.4 Launchers (`bap_launcher_engine.ps1`, `.sh` counterparts, `run_*_bap*`)

A transactional wrapper around an agent: back up developer files next to themselves, inject hooks, MCP config and rule text, count concurrent sessions per workspace under a named mutex, start or find the control plane, `session-start`/`session-end`, run a detached tamper watchdog, recover crashed sessions on the next launch, restore originals when the last session ends. A backup that already contains BAP content is never restored.

### 7.5 Other modules

`bap_harness.py` (`init`, `start-session`, `send-prompt`, `list-sessions`, `stop-session`, `cleanup-all`, `run-governed`), `bap_doctor.py` (health checks), `bap_launch.py`, `agent_guidance.py` (the rule text injected into agent instruction files).

## 8. `python-agent` (SDK for custom agents)

- `bap_sdk/client.py`: `BAPSession` (`start`, `end`, `heartbeat`, `set_prompt`, `exec`, `tool` decorator), `acquire_grant`, `present_grant`, `BAPHttpClient` with `get/post/put/patch/delete` that derives action and resource from method and URL and attaches a grant. `BAPPolicyViolation` is raised on refusal.
- `acquire_grant` works only inside an agent instance (`BAP_IDENTITY_ADDR` set, program started by `bapedge identity run`); it shells out to `bapedge identity grant`.
- `present_grant` calls `bapedge grant present`, which returns `Authorization: DPoP`, the DPoP proof and, for bodies or signed headers, `Content-Digest` and an RFC 9421 signature. The SDK never holds the key.
- `agent.py`, `governed_agent.py`, `rogue_agent.py` are demo agents calling `/api/v1/financial-records` through the gateway.

## 9. Agent runtime integration configs and plugins

| File | Wiring |
|---|---|
| `.claude/settings.json` | `interceptor.exe` on lifecycle and `PreToolUse` (matcher `*`) events, plus a PowerShell hook on settings changes |
| `.claude/managed-settings.json`, `.claude/mcp.json`, `.claude/hooks/policy.cedar` | Managed settings, MCP server, a policy copy that differs from the others |
| `.codex/hooks.json` | SessionStart, UserPromptSubmit, PreToolUse, Stop, SessionEnd to `interceptor.exe` |
| `.agents/hooks.json` | Antigravity: SessionStart, PreInvocation, PreToolUse, Stop |
| `.antigravity/mcp_config.json`, `.copilot/mcp-config.json`, `.cursor/mcp.json` | `bapmcp.exe` MCP server |
| `.cursorrules`, `.cursorignore`, `.vscode/settings.json` | Editor rules |
| `mcp/` | README and sample MCP configs for Claude Desktop and VS Code Copilot |
| `plugins/opencode/index.js` | OpenCode plugin (BAP-807): SessionStart on load, `tool.execute.before/after` call `bap-hook-adapter`; before-hook throws on deny |

These committed files contain absolute paths under one developer's home directory, so they are not portable.

Both OpenCode copies require a successful adapter exit and an explicit JSON `allowed: true` response at session start and before tool use. A failed session blocks tools until the plugin reloads. Missing, invalid or conflicting replies block the tool.

## 10. Packaging, CI and deployment

- **Windows:** `packaging/intune/{Install,Detect,Uninstall}-BAPEdge.ps1`, `build_msi.ps1`. **macOS:** `packaging/jamf/build_pkg.sh`, `postinstall.sh`. **Linux:** `packaging/linux/build_deb.sh`.
- **Server wheel:** `packaging/pypi-server` ships the control plane, gateway and load generator with three entry functions, and a perf `docker-compose.yml`.
- **Docker** (`Dockerfile`): control plane only, `CGO_ENABLED=0`, copies policy and schema, `BAP_MODE=prod`, port 8080, SQLite at `/app/bap-controlplane.db`.
- **Render** (`render.yaml`): free plan, production mode, remote admin allowed, generated secrets, Google OIDC with open social login, policy max age 24 h, ephemeral authority acknowledged, health check `/api/v1/health`. State is lost on redeploy.
- **CI** (`ci.yml`): Go tests per OS; Linux identity and agent-box escape tests; POSIX launcher checks; macOS Seatbelt tests (not required to publish); Python suites on Windows with test builds that allow headless step-up, then restores shipped binaries; capability-claim check; publishes to PyPI.
- **Release** (`release.yml`): qualify, cross-compile, optional codesign and SignTool, build pkg/msi/deb, `SHA256SUMS.txt`, GitHub release, PyPI.
- **Other:** `perf.yml` (manual load test of a published version), `sync-develop.yml`.
- `scripts/ensure_certs.ps1` creates an internal root CA and embeds it in client binaries.

## 11. `scripts`, root scripts and demos

| Group | Files |
|---|---|
| Build and release | `build_binaries.ps1`, `build_wheel.py`, `bump_version.{py,ps1}`, `clean_binaries.py`, `patch_build.py`, `sync_bat.py`, `prune_repo.ps1` |
| Install and setup | `install_bap_global.ps1`, `install_client.ps1`, `setup_user_profile.ps1`, `deploy_bap_shims.ps1`, `ensure_certs.ps1`, `Test-BapFreshInstall.ps1` |
| Checks | `check_capability_claims.py`, `check_cli_reference.py`, `check_launchers*.sh`, `check_stale_copies.*`, `agent_box_check.py`, `identity_linux_check.py`, `probe_production_readiness.py`, `pilot_qualification.py`, `verify_sts*`, `validate_local_orders.py` |
| Operations | `review_session.*`, `watch_session.*`, `supervise_controlplane.*`, `close_sessions.py`, `bap_doctor.*`, `bap_harness.*` |
| Benchmarks | `benchmark_broker.py`, `benchmark_25k_scaling.py`, `benchmark_concurrency_render.py`, `benchmark_ollama.py` |
| Demos | `identity_demo*.py`, `grant_demo.py`, `db_demo.py`, `codex_api_demo.py`, `langchain_agent.py`, `mcp_demo.py`, `spiffe_*demo*.py`, `envoy_standard_demo.py`, `demo_actions.py`, `agent_dashboard_demo.py`, `launch_fleet.py`, `Show-BapStory.ps1`; root `demo_*.py`, `a11.py`; `envoy/demo_envoy*` |
| Spikes | `scripts/spikes/*.ps1` (AppContainer experiments) |
| Manual trial | `try_identity.ps1`: builds into the repo, copies to `%USERPROFILE%\bap-try` and runs a private control plane, test enrollment and identity service there (`agent`, `stop`); see `docs/TRY_IDENTITY_AND_ROLES.md` |

## 12. `perf` and `tests`

### 12.1 `perf/loadgen`

A standard-library Go program that measures register, single-use grant and gateway use over HTTP, plus correctness under concurrency, real `bapedge identity run` agents, and SVID and check-in endpoints. Flags: `-agents` (1000), `-duration` (60s), `-paces` (`10s,1s`), `-bapedge`, `-real-agents` (25), `-fake-backend`, `-svid-workers`, `-endpoint-seconds`, `-skip-new-endpoints`, `-out`. Writes `report.md` and `report.json`.

### 12.2 Tests

Go tests sit beside each package. `tests/` holds the Python and PowerShell suites, run by `scripts/run_python_tests.py`. Coverage by file name **[NAMES]**: control plane and policy studio; grant standards and bounded authority; ZSP; identity, SPIFFE, SDK instance grants; hooks and multi-harness; launchers and installer; egress, containment and adversarial cases; audit, recovery and supervision; packaging, release and CI rules; demos; load tests. No test was run for this document.

The tests are useful acceptance criteria for a rebuild, but several still use `/api/v1/grants/acquire` (appendix A).

## A. Dead and excess code

Method: names appearing once in non-test, non-comment Go code, then checked by search. It misses single-word lowercase names, does not analyse Python, PowerShell or JavaScript for unused functions, and no `deadcode` tool was run. Treat each row as a candidate to confirm before deleting.

### A.1 Broken or unreachable behaviour (look at these first)

| Item | Detail |
|---|---|
| `POST /api/v1/grants/acquire` | Always 403: `handleAcquireGrant` calls `issueGrant` with no claim modifier and `issueGrant` refuses when there is none. Called to show the refusal by `scripts/identity_demo.py`; still called for a grant by `scripts/validate_local_orders.py`, which therefore fails; also called by several tests, and special-cased in `bap-edge/internal/httptransport/host_proof.go` |
| `authz.DecisionPlaneBoundary.CheckTargetActionExecution`, `CheckSecretRetrieval` (control plane) | These trust-boundary check functions have no caller |
| `ShieldVault.VirtualizeCredentials`, `ErrCanaryTripped` | Redaction is used only by tests; the error is never returned |

### A.2 Unimplemented or orphaned

- `bap-edge/internal/managed`: a whole contract package with no implementation and no caller.
- `--enable-simulated-endpoints`: accepted, does nothing.
- `Store.EnsureVersionAtLeast`: comment says it runs at startup; it does not.
- Unused constants: `defaultBaselinePolicy` (`bap-edge/internal/authz/authorizer.go`), `demoIntentClassifierVersion` (`handlers.go`), `errNoGrant` (`bap-gateway/grantverify.go`), scanner `CatUnprotectedSecret`/`CatShadowMCP`, `PluginStateDisabled/Unsupported/Unknown`.

### A.3 Functions with no production caller

- **Control plane:** `Scanner.CurrentEpoch`, `Scanner.TriggerFleetScan`, `Store.ApprovedEffectsFor`, registry `EnrollWithClaims`/`FindWorkstationAgent`/`SupersedeWorkstationAgent`, `LandlockSandbox.CheckPathAccess`, `EBPFProbe.InspectExecve`/`TrackAgentPID`, `session.RecordIntent`/`ResetIntentStats`/`UpdatePrincipalStatus`, `types.CalculateRiskTier`, `RiskTier.RequiresHITL`/`RequiresSandboxIsolation`, `GenerateTPMQuote`/`VerifyTPMQuote`, `FormatSyslogRFC5424`, audit `TotalCount`/`InMemoryCount`, `JWSTrustStore.RotateKey`/`SignClaims`/`VerifyToken`, `SaaSTokenManager.RevokeToken`, `Server.consumeActiveGrant`, `policy.VerifySignature`, `IsStrictToolEnforcement`, `escalationMgr.RequestEscalation` (handlers use `RequestEscalationFrom`). `authz.SignDPoP` is a documented test helper.
- **Edge:** `DefaultTrustBoundaryConfig`, `ValidateCentralRequest`, `SanitizeBrokerEnv`, `ClearDenial`, `DecidePendingApproval`, `PermissionPolicy.ClampCeiling`, `SubmitTaskEnvelope`, `bapsh.ExtractCallCommands`, `capability.FromTaskGrant`, `config.FallbackControlPlaneURL`, `LocalFallbackAllowed`, `identity.GenerateAgentKeypair`, `learn.PrivateTarget`, `sandbox.BuildExecCmd`, `state.ResetForTesting`, `cmd.VerifyLocalAttenuation`, `cmd.resolveAdminToken`, `recordDedup`, `controlLines`, `hookRecentlyActive`.
- **Gateway / hooks:** `TokenExchangeGateway.ExchangeRFC8693Token`, `cchook.unwrapBrokerCommand` (both test only).

### A.4 Excess: duplicated files (identical content unless noted)

| Files | Copies |
|---|---|
| `policy.cedar` | 6 |
| `jose.go`, `grant.go` | 3 each (one per Go module) |
| `spiffeid.go`, `trustdomain.go` (second not hash-checked) | 2 |
| `bap_install.py` (2842 lines), `bap_harness.py` | `bap/` and `scripts/` |
| `bap_launcher_engine.ps1` (1723 lines) | `bap/`, `bap/launchers/`, `scripts/` |
| `run_claude_bap.*`, `run_claude_cli_bap.*`, `run_claude_ide_bap.*`, other `run_*_bap*` | root, `bap/`, `bap/launchers/` (root `run_claude_cli_bap.sh` differs) |
| `review_session.*` | root, `bap/`, `scripts/` (root `.sh` differs) |
| `supervise_controlplane.*`, `watch_session.*`, `verify_sts.*`, `check_stale_copies.*`, `bap_doctor.py`, `bap_launch.py`, `bap_release.py`, `bap_startup.py` | `bap/` and `scripts/` |
| `copilot-wrap.*` | `bap/`, `bap/launchers/`, `copilot/` |
| OpenCode `index.js` | `plugins/` and `bap/plugins/` |

Copies that have drifted: `agent_guidance.py` and `run_claude_scenarios.ps1` (480 vs 808 lines) between `bap/` and `scripts/`.

The Go copies are there because the modules are separate; a shared module would remove them. The script copies look like packaging staging: keep one source and copy at build time.

### A.5 Excess: parallel implementations and surfaces

- Credential-reference and identity-environment logic written twice (`cchook/` and `bap-edge/internal/authz/`), and the broker grammar written twice.
- Control plane `sessionhistory` is a copy of edge `history`.
- Dashboard variants v1, v2, v3 and legacy; `bap-controlplane/inspector*.html` stubs.
- Route aliases: `/api/activity/*` and `/api/v1/activity/*`; several names for register, verify, deregister, heartbeat, tier, JWKS and token exchange.
- Large single files that mix concerns: `cchook/interceptor.go` (about 4500 lines), `bap_install.py`, `plugin.go`, `exec.go`, `cli_tools.go`.

### A.6 Stray files at the repo root

`file` (empty), `ltd-audit.jsonl.recovery-*.cursor` (audit recovery state, committed by accident by the look of it), working notes (`PENDWORK.md`, `PROJECT_MEMORY.md`, `postquantum-chatgpt.md`, `jira-spiffe.md`, `claude-demo.md`, `bap-identity.md`) **[NAMES]**, and many one-line `.bat` wrappers.

## B. Where code and docs disagree, stubs and gaps

Compared with code: the defence-layer claims in `CLAUDE.md`, `docs/capability-matrix.json`, and the omitted commands against `docs/CLI_REFERENCE.md` (spot check). **Not compared:** `README.md`, `ARCHITECTURE.md`, `API_GUIDE.md`, `ZSP_APPROVAL_FLOW.md`, `VISION.md`, `SECURITY.md` and the rest of `docs/`. The two repo checkers (`check_cli_reference.py`, `check_capability_claims.py`) were not run.

**Docs vs code**

| Claim | What the code does |
|---|---|
| `CLAUDE.md` layer 3, content pinning | Edge checks workspace pins first and uses workstation pins only when the workspace manifest is absent. Enrolled or locked machines refuse a missing, empty or unreadable manifest; in audit mode the refusal is recorded as `shadow_deny` and does not block. Enrollment and `bap pin scan` record an explicit empty baseline when there is nothing to pin, and that is accepted. A declared skill must be pinned for this agent or all agents. |
| `CLAUDE.md` layer 5: control plane validates cryptographic attestation | TPM quotes are simulated and `GenerateTPMQuote`/`VerifyTPMQuote` have only test callers. Other attestation paths were not checked |
| `capability-matrix.json` | Agrees: Landlock not implemented, eBPF simulation only, and the effect-level `capability.Set` is not the active grant-to-runner path (`FromTaskGrant` has no production caller) |

**Comments and text that do not match**

- `bapedge` usage text omits several commands (3.2).
- `internal/authority` says no API handler calls it yet, but `api/managed_routes.go` and `workload/issuer.go` use it. The comment is stale.
- `EnsureVersionAtLeast` comment (A.2).

**Stubs and simulations**

- TPM attestation and Landlock/eBPF in the control plane are simulations.
- BAP issues no credential for another service: `/api/v1/egress/exchange` answers 501.
- `managed` contract has no provider.
- Envoy path refuses writes because no body digest is available.

**Security-relevant gaps**

- Cedar substring rules give false positives and are easy to evade (2.3).
- Trust-boundary checks in the control plane are never called (A.1).
- Token minter and used-token state are in memory, so a restart forgets them.
- The Windows restricted token does not restrict file access (3.5).
- Runtime configs committed with one developer's absolute paths.
- Program approval and grant-rule enforcement are both off by default; with enforcement off a role changes an agent's name, not what it may do.
- `bapedge claude` and hook sessions never call `identity run`, so Claude, Copilot and Codex sessions are labels, not proven identities.
- A workstation has no role of its own yet, and roles have no publisher-signature condition (ADR-016).
