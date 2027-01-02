# BAP Command & Binary Reference

Comprehensive operational and reference documentation for the BAP (Bounded Authority Plane) Zero-Trust platform.

Reviewed against the source command dispatchers and argument parsers on 2026-11-19.
This describes this checkout; an installed release may expose fewer commands. Check
`bapedge version --json` before comparing behavior. Examples document syntax; they
do not grant authority to change trust, pins, policy, credentials, or approvals.

Navigation: [launchers](#22-governed-agent-launchers), [ZSP and auto-approval](#25-zero-standing-privilege-zsp--playback),
[cross-folder trust](#27-cross-folder-authority--permissions), [pins](#210a-content-pins),
[boundary and learning](#211-process-boundary-egress-and-learning), [integration commands](#213-lifecycle-and-integration-commands).

---

## 1. Architecture Overview: The 7 Core Binaries

BAP delivers enterprise-grade defense-in-depth across 7 dedicated binaries:

| Binary | Alias / Package | Role & Responsibility |
|---|---|---|
| **`bap` / `bapedge`** | `bapedge.exe`, `ltd-agent` | Workstation Local Trusted Daemon (LTD), policy engine, execution broker sandbox, and agent launcher. |
| **`bapcontrolplane`** | `bap-controlplane.exe` | Central policy authority, RFC 8693 STS token issuer, OTC enrollment authority, and audit aggregator. |
| **`bapdashboard`** | `bapdashboard.exe` | Dedicated HTTPS operator console, cockpit telemetry UI, and OBO exchange inspector. |
| **`bapgateway`** | `bapgateway.exe` | Egress Policy Enforcement Point (PEP), reverse proxy, and single-use credential consumer. |
| **`bapmcp`** | `bapmcp.exe`, `bapedge mcp` | Model Context Protocol (MCP) server exposing zero-trust execution and task grant tools to AI agents. |
| **`cchook` / `interceptor`** | `cchook-interceptor.exe` | Native hook interceptor (Layer 1A) for Claude Code, Copilot, Antigravity, and Codex. |
| **`bap-hook-adapter`** | `bap-hook-adapter.exe` | Universal cross-agent plugin runtime adapter bridging in-harness events to the BAP broker. |

---

## 2. `bap` / `bapedge` CLI Reference

`bap` and `bapedge` are the primary workstation CLI. The Python `bap` entry point
proxies the edge binary; use `bapedge` when diagnosing
which native command implementation ran. Windows accepts `bapedge.exe`.

Go flag parsers generally stop at the first positional argument. Put flags before
positional arguments unless a command explicitly reorders them. For `trust` and
`untrust`, use `--flag=value` for value flags because their current reordering parser
does not reliably preserve separated flag/value pairs.

### 2.1 Set Up, Identity & Onboarding

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap login` | `[--server <url>] [--provider entra\|okta\|generic] [--force] [--no-daemon] [--type laptop\|desktop\|server] [--ca-cert <path>] [--config <path>]` | Authenticate/enroll and synchronize signed policy. Parser also accepts `--email`, `--department`, `--groups`, `--verify-now`, `--admin-token-file` and development-only `--insecure`; these do not establish a verified production identity by themselves. `--verify-now` needs the administrator token (see below). |
| `bap register` | `[--server <url>] --code <code>` or `[flags] <code>` | OTC enrollment. Also accepts `--instance-id`, `--config`, `--ca-cert`, development-only `--dev` (needs the administrator token) with `--admin-token-file`, and `--insecure`. |
| `bap logout` | `[--config <path>] [--ca-cert <path>] [--force] [--insecure]` | Deregister and clear local enrollment (`alias: deregister`). Local cleanup happens even if remote deregistration fails; `--force` is accepted and changes nothing. The cached signed policy stays. `--insecure` is development-only. See [Three ways to enroll](ONBOARDING.md#three-ways-to-enroll). |

`login --verify-now` and `register --dev` enroll without a person signing in, so they
need the control plane's administrator token, from `BAP_ADMIN_TOKEN` or
`--admin-token-file`. There is no flag that takes the value. It is sent only to this
machine or over HTTPS with certificate checking, and no redirect is followed. Use them
for administration and CI, not on a developer's machine where an agent runs. A
workstation whose enrollment is rejected does not re-enroll by itself: sign in again,
or ask an administrator for a one-time code.
| `bap setup` | `[--app claude-code\|antigravity\|codex\|copilot\|opencode\|all] [--dir <workspace>] [--server <url>] [--force]` | Persistent workstation configuration and plugin installation. Defaults to `claude-code`; writes configuration, unlike process-scoped `bap run claude`. Successful setup output does not prove a native client accepted its callbacks. |
| `bap enable` | Same flags as `setup` | Alias dispatch to the setup implementation; does not itself start the daemon. |
| `bap doctor` | `[--fix] [--repair-policy] [--hook-copies-json]` | Inspect environment and hook copies; repair flags can mutate state. Health/readiness does not prove five-layer participation. |
| `bap onboarding begin` | *(none)* | Create a bounded reporting probe and print a prompt for the human to submit in a supported native Claude session. |
| `bap onboarding check` | `[--require]` | Check correlated callback/reporting observations; `--require` fails if evidence is absent. Does not automate native approvals or prove execution success. |
| `bap ensure-enrolled` | *(none)* | Run the enrollment consistency/remediation check. A genuinely unenrolled machine still needs enrollment. |

### 2.2 Governed Agent Launchers

Launch coding clients with BAP session identity and integration lifecycle. Launching
does not establish that every native tool was intercepted or that the entire client
is contained by an OS boundary. Native-hook support depends on the host integration;
received broker/MCP requests are evaluated independently when native hooks are absent.

```powershell
bap run claude [args...]      # Launch Claude Code CLI under active governance
bap run claude-code [args...] # Alias
```

**Common Launcher Flags:**
* `--server=<url>`: Override control plane URL for this session (defaults to global setting in `bap-config.json`).
* `--no-hooks`: Restricted development option in the shared parser; requires developer override. The deterministic Claude launcher rejects it even with override.

Claude does not start without an identity. `bap run` does not support Copilot,
OpenCode or Antigravity yet: their hooks are not verified.

Claude owns `--settings` and `--setting-sources`; downstream flags that
conflict with its registration ownership are rejected. It selects one effective BAP
registration per lifecycle event, reuses managed registrations, preserves source
files, and cleans owned temporary journals on exit or later stale-owner recovery.
Ordinary user preferences such as `autoUpdatesChannel` survive duplicate-hook
reconciliation. Mandatory managed conflicts remain explicit errors. Network/5xx
outages during a session retain local enforcement and queued reporting; a new launch needs
the control plane, for the identity. Revocation, missing
authority and enrollment failures are not converted into permission to run.

```powershell
bap run codex [args...]       # Launch Codex under a managed install
```

`bap run codex` is **not yet proven on a real install**: it checks that the managed files are in
place and that the installed hook answers, not that Codex loads them. It starts Codex only when:

* `bapedge managed install --clients codex ...` has been run, by this version of bapedge (Windows and
  Linux only);
* the identity service gives Codex an identity. Unapproved, it can request registration but does not
  run, restricted or otherwise.

It adds `--no-daemon`, so that Codex does not hand the work to its shared background server, which
has no identity. It refuses the flags and subcommands that switch the hook or sandbox off or move the
run elsewhere or run another program as Codex, such as `--yolo`, `--disable`, `-c`, `--profile`, `--remote`, `--trust`, `sandbox` and
`--sandbox danger-full-access`.

#### `bap client`

| Command | Description |
|---|---|
| `bap client login` / `logout` | Authenticate the workstation with the corporate IdP (OIDC device flow), or deregister it and purge credentials. |
| `bap client status` | Inspect local client sessions and layer compliance. |
| `bap client list` | List supported AI coding clients and integration status. |

### 2.3 Daemon & Service Lifecycle

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap start` | `[--foreground] [--server <url>] [--port <port>]` | Start background daemon; default local IPC port 18446. |
| `bap stop` | *(none)* | Gracefully terminate background supervisor daemon. |
| `bap restart` | *(none)* | Restart background supervisor daemon. |
| `bap status` | `[--server <url>] [--json] [--no-sweep] [--fix] [--no-fix]` | Inspect sessions, daemon, policy and pending telemetry. By default may reconcile/sweep state; use `--no-sweep --no-fix` to suppress those automatic operations. Readiness is not compliance proof. |
| `bap sweep` | `[--server <url>] [--force]` | Reconcile orphaned sessions and retry pending reports. `--force` ignores normal PID liveness checks; it is not routine concurrent-session cleanup. |
| `bap daemon` | `start`/`run`, `stop`, `status [--json]` | Low-level daemon management. Use top-level `bap restart` for restart. `daemon supervise` is an internal supervisor entry point. |

### 2.4 Policy, Inspection & Broker Sandbox

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap exec` | `[--timeout <dur>] [--progress] [--shell <shell>] [--json\|--raw] "<command>"` | Evaluate and execute a command through the broker. Flags must precede the command. See [quoting](#24a-quoting-rules-for-bap-exec). |
| `bap check` | `"<command>"` | Decision-only broker evaluation (alias: `authorize`). Does not execute the requested command; policy checks and audit/reporting can still produce state. |
| `bap why` | `"<command>"` | Explain Cedar policy decision directly in terminal with matched rules and remediation advice (alias: `explain`). |
| `bap sync` | `[--server <url>] [--policy-dir <path>] [--agent-id <id>]` | Synchronize the signed policy cache. |
| `bap config` | `show` | Display resolved control plane, API gateway, trust domain, and enforcement mode. |
| `bap config` | `set [--server <url>] [--gateway <url>] [--envoy <url>] [--mode enforce\|audit] [--global]` | Update endpoints and mode. Endpoints may be set in a local file. The **mode** is honoured only from workstation-level config (state config, `~/.bap`, `ProgramData`/`/etc/bap`, managed lock); a repository `bap-config.json` that asks for `audit` is ignored and shown under `ignored_sources` in `bap status`. |
| `bap config` | `set [--global] approval handoff\|ask` | Who runs a command that needs approval. `handoff` (default): the agent does not run it; it lists the commands for a person. `ask`: a pending request is raised and the agent retries once approved. Under `handoff`, `git add`, `commit` and `stash` are handed over too. Only a person can change it; it is read from workstation-level config only. |
| `bap policy` | `show` · `test "<command>"` | **Read only on a workstation, no administrator token.** `show` prints the signed permission toggles in force here (after a sync). `test` explains which rule decides each part of a command. `set`, `preset`, `reset` and `suggest` are refused here: they are control plane matters. |

#### Policy administration (`bapcontrolplane policy`)

Needs `--admin-token` or `BAP_ADMIN_TOKEN`. Refused inside an agent session (`BAP_IN_BROKER`).

| Command | Description |
|---|---|
| `bapcontrolplane policy show` | The switches (`git-local`, `git-sync`, `git-rewrite`, `git-push`, `workspace-edit`, `build-test`, `interpreters`, `network-egress`) and their tiers. |
| `bapcontrolplane policy set <toggle> allow\|approve\|deny` | Change one switch fleet-wide. Advances the policy version and is audited. |
| `bapcontrolplane policy preset balanced\|developer\|push-only\|strict` | Apply a preset. |
| `bapcontrolplane policy reset` | Return to shipped defaults. The command deny list is kept. |
| `bapcontrolplane policy deny-command <program>...` | Refuse these programs on every workstation; no approval can run them. See [PERMISSION_POLICY.md](PERMISSION_POLICY.md#command-deny-list) for matching and limits. |
| `bapcontrolplane policy allow-command <program>...` | Remove programs from the deny list. |
| `bapcontrolplane policy suggest [--days N]` | Read-only suggestions from the fleet's audit trail: switches to loosen (with a replay of prompts removed), review, or tighten. Counts and action names only. |

Admin API: `POST /api/v1/admin/policy/settings` (`permission_tier`, `permission_preset`, `permission_reset`)
and `GET /api/v1/admin/policy/suggestions?days=N`. The tiers travel in the Ed25519-signed bundle
(`permission_tiers=` line). See [Permission policy](PERMISSION_POLICY.md#permission-toggles-control-plane-owned).
On the reviewed workstation (daemon v1.14.10) `bapedge policy test "git commit -m x"` prints
`ALLOW git:commit:write repo:local rule=allow-git-local` and states that the engine uses the shipped rules plus
the signed control plane toggles. Since 2026-12-06 `policy test` also ends with the broker's verdict:
`AUTO-PERMIT` (the broker issues a single-use permit by itself), `NEEDS-APPROVAL` (a human decides) or `DENIED`,
with the reason, and it accepts `--shell <bash|sh|zsh|cmd|powershell|pwsh>` because quoting rules differ. It
uses the same checks as the broker and has no side effects: nothing is run, minted or consumed. The agent hook
admits `bapedge policy show`, `bapedge policy test` and `bapedge policy what-if` (read-only) and still refuses
`set`, `preset`, `reset` and `suggest`. `bapedge policy what-if "<command>"` gives the same verdict and, for
each effect, the level, control, deciding layer and its version, any exception, and what a person can do next. `bapedge zsp authorize` is a human command: inside an agent session it refuses and tells the
agent to run its command normally. See [Grants and permits](GRANTS_AND_PERMITS.md) for the vocabulary.

Broker defaults: timeout 30 minutes (or `BAP_EXEC_TIMEOUT_SEC`), bounded to 24 hours;
progress is opt-in. Shells: `auto`, `bash`, `sh`, `zsh`, `cmd`, `powershell`, `pwsh`.
Explicit shell selection does not silently fall back. Additional parser options:
`--policy`, `--source`, `--session-id`, `--server`/`--server-url`, `--audit-log`,
`--mode enforce|audit|shadow`, `--prompt`, `--skill`, `--verify-pins`,
`--decision-only`/`--check-only`, and `--cmd-b64`. Native integration handoff also
uses `--reporting-layer`, `--caller-binary`, `--caller-hash`, `--tool`, `--target`,
`--consume`, `--tool-use-id`, `--tool-input-sha256`, `--tool-outcome`, `--argument-command` (a connector
tool's `command` argument, which only adds refusals no approval lifts), and
`--stepup-decision`. These metadata flags are not approval credentials. Workspace
and enterprise policy can prohibit changing enforcement, pin verification or audit
settings; documenting a parser option does not authorize bypassing those rules.

Enrolled or locked machines require a readable, nonempty pin manifest for commands
and native tool requests. Neither audit mode nor `--verify-pins=false` waives this
check. A named skill must be pinned for the caller or for all agents.

### 2.4a Quoting rules for `bap exec`

The command is one string. On Windows, PowerShell parses that string first, so the escape character is the
backtick (or a doubled quote), **not** a backslash. `bapedge exec "git commit -m \"msg\""` is split by
PowerShell before BAP sees it and is rejected or mangled. Prefer single quotes *inside* the double-quoted string.

| Situation | Behaviour |
|---|---|
| `bapedge exec "git commit -m 'Fix a; b'"` | Works. Operators inside quotes (`; \| & > <`) are data, not shell operators. |
| `bapedge exec "git commit -m 'Co-Authored-By: X <x@y.com>'"` | Works (build v1.13.39 / `ebc22faa` or later). Older builds fail with `exit status 1`. |
| `git status && echo done`, `git status ; calc`, `a \| b`, `a > file` | Unquoted operators still run through `cmd.exe /c` and every sub-command is evaluated by policy. |
| Unterminated quote | Never guessed at; falls back to the conservative `cmd.exe` path. |
| Unquoted commands and `cmd` builtins (`echo`, `dir`) | Unchanged, run through `cmd.exe /c`. |
| Long or multi-paragraph messages | Use a file: `git commit -F <file>`. This avoids quoting entirely and works on every build. |

A quoted command with no unquoted operator runs directly with an exact argument list when the program is on
`PATH`. Implementation: `bap-edge/internal/sandbox/argv.go` (`hasUnquotedShellOperator`, `splitArgv`).

### 2.4b Restricted Go Shell (`bapsh`) and `--shell bapsh`

`bapsh` (`bap-edge/internal/bapsh`) is an in-process, pure Go POSIX shell interpreter powered by `mvdan.cc/sh/v3`. It replaces spawning host shells (`cmd.exe`, `powershell.exe`, `/bin/sh`) with AST-level evaluation and interception.

#### Execution modes:
- `bapedge bapsh -c "<script>"`: Direct invocation of the restricted shell.
- `bapedge exec --shell bapsh "<command>"`: Invokes `bapsh` under the BAP execution broker.

#### How `bapsh` interacts with Zero Standing Privileges (ZSP):
1. **AST-Level Interception:** Every command in pipelines, subshells, and sequences is intercepted via `interp.ExecHandler` prior to execution.
2. **Authority & Credential Shielding:** Arguments referencing `.bap`, `.bapstate`, cryptographic pins, `.env`, `.aws/credentials`, or private keys are denied fail-closed with zero policy evaluation.
3. **Read-Only Exemption:** Workspace inspection (`git status`, `git log`, `git diff`, directory listing) executes without burning grants.
4. **Broker-Mediated ZSP Evaluation:** For mutating or privileged actions, `bapsh` queries `authz.AuthorizeSessionCommandBatch`. If an active JIT grant exists or the batch qualifies for an automatic grant under Cedar policy, it consumes/executes without agent friction.
5. **HITL Escalation** (`approval ask`; under the default `handoff` the command is handed to a person and no request is raised)**:** If human approval is required, `bapsh` automatically registers a pending approval in the ZSP inbox (`req-xxxx`) and exits with instructions for the human operator (`bapedge zsp approve <id>`). Agents do not mint grants or approve requests directly.

| Flag / Command | Usage | Description |
|---|---|---|
| `bapedge bapsh -c "<cmd>"` | Interactive / Agent execution | Runs `<cmd>` in the in-memory restricted AST interpreter |
| `bapedge exec --shell bapsh "<cmd>"` | Broker-supervised execution | Runs `<cmd>` through broker lifecycle, FIM check, and `bapsh` containment |

### 2.5 Zero Standing Privilege (ZSP) & Playback

BAP operates on Zero Standing Privileges: agents start with zero authority and acquire short-lived, least-privilege JIT TaskGrants.

**Interactive approval inbox:** in your own terminal, run `bap zsp`. It automatically
finds pending requests, displays their client/session, linked session, intent,
actions, resources, use limits and expiry, and offers approve/deny/skip/quit.
Each approval still requires a separate one-time code. It waits for newly arriving
requests until Ctrl+C; no request ID needs to be copied. `bap zsp inbox` reviews the
current queue once; `bap zsp inbox --watch` keeps waiting. In noninteractive output,
bare `bap zsp` prints usage instead of opening a console. Existing explicit
`approve <id>`/`deny <id>` commands remain available.

The inbox is compiled into the normal edge binary, not a separate preview-only
program. `update_binaries.ps1` rebuilds and stages it, and the wheel builder compiles
the same source for each release target. The Windows updater and native wheel
builds check `bapedge zsp --help` for the inbox before deployment/packaging.
`bap install` copies that packaged edge binary; it does not compile new source or
upgrade an old wheel by itself. Existing installations need a newly built package
installed before `bap zsp` gains the new behavior.

The console and approve/deny operations are agent-blocked at supported hook/broker
boundaries; the console also rejects broker-marked processes and nonterminal input.
Aliases are covered, including `autoapprove enable`. Changed requests cannot be
approved against an older displayed snapshot: all reviewed fields are rechecked
under the store lock before minting. Request-provided terminal control characters
are escaped. EOF, skipped requests and invalid choices never grant authority.

**Human-authentication limit:** a terminal and a code are not cryptographic proof
of a human. An agent with same-account process/PTY control or direct authority over
local signing state is outside this guarantee. Strict separation requires a trusted
approval service or a human-held signing key outside the agent's security context.
Do not expose the approval terminal to an agent. Agent `zsp authorize` and read-only
status/list operations remain supported; restricting every ZSP command to humans
would prevent agents from requesting legitimate grants.

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap zsp inbox` | `[--watch]` | Human interactive review; no IDs required. Bare `bap zsp` watches when launched in an interactive terminal. |
| `bap zsp help` | Aliases: `--help`, `-h` | Print usage without opening the inbox or approving a request. |
| `bap zsp stats` | `[--json]` | Count approval requests per session: asked, approved, denied, unanswered. A request cannot be edited, so approved means accepted unchanged. |
| `bap zsp init` | `[--session-id <id>] [--client <client>] [--json]` | Initialize the session principal with zero standing privileges. |
| `bap zsp status` | `[--session-id <id>] [--client <client>] [--all] [--all-sessions] [--json]` | Inspect grants; `--all` includes burned/expired grants and `--all-sessions` spans sessions. |
| `bap zsp grants` | Same as `status` | Alias; `zsp list` is another alias. |
| `bap zsp playback` | `[--limit <n>] [--json]` | Replay recorded grants across the workstation; default limit 50. Does not accept `--all-sessions`. |
| `bap zsp authorize` | `--session-id <id> --mission <m> --goal "<text>" --actions <a,b> [--resources <r>] [--max-uses N] [--ttl <dur>] [--authorized-by <email>] [--client <c>] [--json]` | Submit a 4-Tuple Task Authorization Envelope to the policy engine. Defaults: `--mission TASK_EXECUTION`, `--resources workspace://current`, `--max-uses 1`, `--ttl 300s`. Run it as a **standalone** command (no `&&`, `;` or `\|`). A grant is minted, **or** a human-approval request id is raised, **or** the request is denied. |
| `bap zsp approvals` | *(none)* | Read-only list of pending requests; humans and agents may inspect. Decisions remain guarded. |
| `bap zsp approve` | `<req-id> [--once] [--hours 1-12] \| --remember [--days 1-30]` | Human only: approve a pending request. Requires a one-time code typed in the developer's own terminal. Blocked for agents. For `go test` and `go vet`, approval covers that command in that folder for the rest of the session (4 h; `--session` says the same); `--once` covers only this request. For a connector (MCP) tool or another tool with no file, approval covers that tool **with any arguments** for the session (4 h, `--hours` up to 12); `--once` covers one call. BAP checks the tool's name, not what it does. `--remember` also permits that exact command again without asking (default 7 days); see [APPROVAL_COACH.md](APPROVAL_COACH.md). |
| `bap zsp deny` | `<req-id>` | Human only: deny a pending request. Blocked for agents. Also removes a remembered rule for that command. |
| `bap zsp coach` | `[list] \| forget <rule-id> \| forget --all` | Remembered commands and suggestions; forgetting only tightens. |
| `bap zsp autoapprove` | `[status]` | Inspect the bounded approve-tier window; no subcommand defaults to `status`. |
| `bap zsp autoapprove on` | `[--duration <duration>]` | Human only, terminal challenge required. Default 1 hour, maximum 8 hours. Alias: `enable`. |
| `bap zsp autoapprove off` | *(none)* | Close the window immediately. Alias: `disable`. |
| `bap zsp check` | `[--session-id <id>] [--client <client>] --action <action> [--resource <resource>] [--command <text>] [--consume]` | Verify coverage; `--consume` spends one use. Resource defaults to `workspace://current`; emits JSON. |
| `bap zsp revoke` | `[--session-id <id>] [--grant-id <id>]` | Revoke one grant or all grants for the resolved session. |
| `bap zsp policy-sign` | `--file <permission-policy.json>` | Human-operator path: validate, sign and install a permission-policy override. |

`zsp authorize` also accepts `--requesting-session-id`, `--prompt`, and human-only
`--oob-approve`. `zsp request` aliases `authorize`; `zsp requests` aliases `approvals`.
An approver email or `--oob-approve` flag is not proof of human approval: the latter
requires an interactive challenge. Use the real BAP session ID, not a fabricated one.

**Grant classes.** The class is chosen by the actions requested, and `--max-uses` is clamped to the class ceiling.

| Class | Actions | Uses / TTL |
|---|---|---|
| `workspace_edit` | `fs:file:write` only | Honors `--max-uses N` (request one grant sized for a batch of edits). |
| `single_use` | Anything mixed or executable (`cli:bash:exec`, `git:commit:write`, `dev:go:-C`, …) | 1 use, 300 s. One command per grant. |

**Approval flow.** A request returns one of: `JIT TaskGrant Minted` (proceed through `bapedge exec`);
`High-Risk Escalation Blocked … HITL REQUEST RAISED: req-…` (stop, tell the developer, wait for
`bap zsp approve`); or a policy denial. An approval covers only the action requested. Approving
`cli:bash:exec` does not cover `dev:go:-C`. When `BAP ZSP AUTO-APPROVE ON` appears, routine (approve-tier)
requests are eligible without a per-request prompt. Signed policy denies, protected
governance actions and rules requiring separate human approval remain enforced.
Eligibility follows the actual action/resource policy, not a promise that every
command of a particular name is eligible. An already pending request still requires
its explicit approval path; a banner is not approval. See
[ZSP_APPROVAL_FLOW.md](../ZSP_APPROVAL_FLOW.md) for the authorization workflow.

Human terminal examples (documentation only):

```powershell
bap zsp autoapprove status
bap zsp autoapprove on --duration 30m
bap zsp autoapprove off
```

Auto-approval is off by default, expires automatically and records a distinct
`auto_approve` delegation. It does not disable broker, hook, integrity or
control-plane checks. Developer override is a separate, broader development mode
and makes a run unsuitable for normal enforcement validation.

### 2.6 Human-in-the-Loop (HITL) Step-Up Escalations

When an agent requests an action outside routine policy (e.g. interpreter execution `dev:python:exec`, network egress), it triggers a step-up challenge.

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap stepup list` | *(none)* | List pending out-of-scope escalation requests from the Central Control Plane. |
| `bap stepup request` | `<task_id> <action> <resource> [reason]` | Submit an out-of-scope task escalation request to the control plane inbox. |
| `bap stepup status` | `<escalation_id>` | Query the escalation ID returned by the request. |

The CLI implements `request`, `status`, and `list` only. Central escalation decisions
use the authorized control-plane UI/API. Local `zsp approve` handles local pending
ZSP requests; these are separate workflows.

`request` and `status` need an enrolled workstation. A session ID, if set, must be
registered to that workstation, and `status` answers only for requests it made. The
control plane records the workstation's agent ID, replacing the one sent. `list` is an
administrator route; the CLI sends the workstation credential, so it is refused.

### 2.7 Cross-Folder Authority & Permissions

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap trust` | `[--project\|--global\|--session] [--session-id=<id>] [--actions=write,delete] [--months=1\|3\|6\|9\|12] [--json] <path>` | Human-operator cross-folder mutation authorization. Every permission expires: project and global after `--months` (default 1), session after 24 hours. Project scope is default; actions default to `write,delete`. `all` is accepted. `read` is not a grant action. Forbidden roots, home and credential locations remain protected. |
| `bap untrust` | `[--project\|--global\|--session] [--session-id=<id>] <path>` | Human-operator revocation; specify the same scope as the grant. |
| `bap permissions` | *(none)* | List all active cross-folder authorizations across session, project, and global scopes. |

`bap trust list` and `bap trust` with no path list permissions. There are no
`--path`, `--scope` or `--ops` flags in this handler. Trust expands the filesystem
boundary; it does not mint a TaskGrant or override Cedar policy or secret protection.
Agents cannot authorize their own cross-folder mutations.

```powershell
# Human terminal, only after authorizing this directory:
bap trust --project --actions=write '..\shared-library'
bap permissions
bap untrust --project '..\shared-library'
bap trust --session --session-id=sess-example --actions=write '..\shared-library'
```

Current limitations: session trust also writes the implementation's `default`
session alias; do not assume strict single-session isolation from this CLI alone.
Its `--json` formatter currently prints Go slice notation for `actions`, so consumers
must not assume the result is valid JSON. Both are code-review findings, not intended
security guarantees.

### 2.8 Native Plugin Management (Layer 1A)

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap plugin list` | `[workspace]` | List discovered and installed native plugins across Claude Code, Copilot, Antigravity, OpenCode, and Codex. |
| `bap plugin install` | `[--dir <workspace>] <claude\|copilot\|antigravity\|opencode\|codex\|all>` | Persist native plugin integration files. |
| `bap plugin uninstall` | `<claude\|copilot\|antigravity\|opencode\|codex\|all>` | Safely remove native plugin registrations. |
| `bap plugin verify` | `[client]` | Inspect configuration/health; synthetic component checks do not prove native-host acceptance. |
| `bap plugin status` | `[--dir <workspace>]` | Report plugin health/status. `plugin inspect` is not implemented. |
| `bap plugin layers` | *(none)* | Print layer descriptions/readiness, not proof that each layer evaluated an action. |

### 2.9 Closed-Loop Policy Recommendations

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap recommend` | `[--limit <n>] [--audit-log <path>]` | List recent blocked effects; default limit 15. |
| `bap recommend` | `--pick <n> --justify "<reason>"` | Submit a recommended policy relaxation for routine build/test commands to administrator. |
| `bap recommend` | `--status` | Check status of recommendations submitted by this workstation. |
| `bap review recommend` | *(none)* | Same recommendation flow accessible directly from the session reviewer. |

### 2.10 Enterprise Security, Forensics & Integrity

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap rollback` | `[--session-id <id>] [--checkpoint-id <id>] [--file <path>] [--list] [--json]` | List checkpoints or restore approved files. There is no `--dry-run`; use `--list` for inspection. |
| `bap pin` | See [content pins](#210a-content-pins) | Manage content hash baselines; `pin status` is not implemented. |
| `bap scan` | `[--json] [--fail-on critical\|high\|medium\|low] [--manifest <path>] [--fix] [workspace]` | Injection/drift scan. Default failure threshold `high`; `--fix` pins clean discovered assets. No `--dir` or `--strict`. |
| `bap shield` | `scan [dir]`, `plant-canary [dir]`, `check-canary <payload>` | Operator credential-discovery/canary utilities. Do not run a scan where workspace policy forbids credential access. These commands do not prove ambient OS credential isolation. |
| `bap antibypass` | `status` or `check "<command>"` | Inspect/check command-pattern rules. The status banner does not prove all network paths are mediated; there is no `verify` or `enforce` subcommand. |
| `bap delegate` | `mint`, `run`, `status`/`tree`, `help` | Attenuated child grants and lineage. `mint`/`run` accept `--child-agent`, `--child-app`, `--session`, `--scopes`, `--action`, `--resource`, `--ttl` (minutes; default 15), `--server`, and `--parent-token` (prefer the `BAP_GRANT_TOKEN` environment binding over exposing a token in arguments). `mint` also accepts `--json`; `run` separates its command with `--`. |
| `bap verify-log` | `[--file <audit.jsonl>]` | Verify the audit hash chain; default resolves the configured local audit log. |
| `bap dev-override` | `on [--duration <duration>] [--reason <text>]`, `off`, `status` | Human-controlled development override; default 4 hours, maximum 12 hours. Requires a permitted development build/environment (`allow_dev_overrides=true` in version JSON). Agents must never enable it. See [build modes](#81-build--package). |
| `bap version` | `[-v] [--version] [--json]` | Display semantic version, git commit, build date, and architecture. |

### 2.10a Content Pins

`pin` selects the workspace manifest when present; otherwise it uses the default
state manifest. Inspect the reported manifest path before any mutation. Empty or
missing pins cannot prove protected-file coverage. Agent scope filters apply to
verification results; `verify --scope` currently calls `VerifyAll` before filtering.

| Command | Flags / operands | Effect |
|---|---|---|
| `bap pin list` | `[--json]` | Inspect assets, IDs, scopes, paths, hashes and attestation metadata. |
| `bap pin verify` | `[--scope <agent>] [--json]` | Verify hashes; mismatch returns nonzero. Alias: `pin check`. An empty result can be clean without verifying any asset; inspect counts. |
| `bap pin add` | `[--id <id>] [--type skill\|mcp_tool\|prompt\|script] [--scope <agent>] <path>` | Compute and persist a new baseline. Default type `skill`; scope is inferred if omitted. Use an explicit scope for shared `AGENTS.md` assets. |
| `bap pin update` | `[--all] [asset-id ...]` | Recompute approved baselines; `--all` updates every asset. Review modifications before re-attesting. |
| `bap pin scan` | `[--dir <workspace>]` | Discover and pin workspace assets; this writes the manifest and can replace discovered IDs. |
| `bap pin unpin` | `[--all] [asset-id ...]` | Remove selected entries or every entry. |
| `bap pin clear` | *(none)* | Persist an empty manifest. |
| `bap pin reset` | `[--dir <workspace>]` | Clear then rediscover/re-pin the workspace. |

Read-only examples:

```powershell
bap pin list --json
bap pin verify --scope codex --json
```

Mutation syntax, for an authorized operator and a disposable example file:

```powershell
bap pin add --id script:example --type script --scope all './diagnostic-fixture.txt'
bap pin update script:example
bap pin unpin script:example
```

Do not clear, reset or update real protected-file pins to make a failing check pass.
These are baseline changes, not repairs of the original content. Current `update`
and `unpin` handlers can print per-asset failures while returning success overall;
check the subsequent list/verify results. The broker's pre-existing content-pinning
path also contains automatic baseline reconciliation for some instruction/policy
files; a successful broker result alone is therefore not proof that no prior drift
occurred. Review the verifier observations and baseline provenance.

### 2.11 Process Boundary, Egress and Learning

These are human-operator profile controls. They are separate from TaskGrant issuance
and do not replace signed policy or corporate egress requirements.

| Command | Flags / operands | Behavior |
|---|---|---|
| `bap run` | `claude [args...]`, `codex [args...]`, or `[--provider <provider>] [--print] [--image <image>] [--docker-network <name>] -- <command> [args...]` | An agent name launches it under governance; after `--`, execute with the selected boundary. `auto` selects AppContainer on Windows, bubblewrap on Linux, Seatbelt (native execution unverified) on macOS. Missing providers fail instead of running unsandboxed. `--print` renders a specification only. Docker defaults to network `none`; it is not the default provider. |
| `bap egress list` | *(none)* | Show the current workspace profile and allowed destinations. |
| `bap egress allow` | `<host[:port]>` or `<*.domain>`, `[--months 1\|3\|6\|9\|12]` | Persist an operator-approved profile destination and approval event for `--months` (default 1); run it again to renew. A host without a port covers ports 80 and 443 only; name any other port (`db.example.com:5432`). Does not authorize bypassing a required enterprise gateway. |
| `bap egress serve` | `[--addr <address>]` | Start the standalone profile proxy; default `127.0.0.1:3128`. A proxy alone does not close other network paths. |
| `bap learn` | *(none)* | Propose changes from recorded effects belonging to this workspace. |
| `bap learn report` | *(none)* | JSON metrics, proposals and prediction mismatches. |
| `bap learn profile` | *(none)* | JSON profile recommendation; does not apply it. |
| `bap learn apply` | `<host>` | Apply a matching mined proposal and record an operator decision. |

Provider values are `auto`, `appcontainer`, `bwrap`, seatbelt (native execution unverified), and `docker`.

See [capability model](CAPABILITY_MODEL.md) and [learning loop](LEARNING_LOOP.md)
for provider and authority limitations. Rendering a Linux/macOS spec is not native
runtime acceptance on those operating systems.

### 2.12 Actual Layer Evidence and Diagnostics

`bap status` prints two separate tables. **Layers L1-L5** say where an action can be
intercepted (hooks, MCP, shims, broker, gateway). **Controls C1-C5** say which check
actually ran in the last 24 hours (C1 hook block, C2 broker policy, C3 content pinning,
C4 anomaly risk, C5 control-plane attestation). Both are read from the audit ledger and its
recovery archives, counting an event once; `NOT_OBSERVED` means no evidence reached the
ledger, never that a layer is off. `status` also prints `IDENTITY & AUTHORITY` (identity
service, active grants, auto-approve window, pending approvals), `POLICY FRESHNESS`,
`HOOK COMMANDS` and `SELF-HEAL`.

`bap plugin layers` reports the same five interception layers, derived from
live producer observations:
1. native hooks and plugins, 2. BAP MCP, 3. terminal shims, 4. execution broker and
OS boundary, 5. resource gateway PEP. A layer reads `OBSERVED` only when it has
produced real events in the last 24 hours; otherwise `NOT_OBSERVED` (or `AVAILABLE`
for the broker, which cannot attest OS-wide enforcement). Installation/readiness and
transport labels do not establish participation. Any layer may deny; a missing upper
layer never prevents a lower layer from evaluating an independently received request.
File-integrity pinning, the anomaly risk engine and control-plane attestation are
cross-cutting controls, not layers.

`bap grant` is the presenter side of [ADR-012](adr/ADR-012-Standards-Based-Grants.md):

| Command | Arguments / Flags | Description |
|---|---|---|
| `bap grant present` | `--url <full URL>` (required), `--method <M>` (default GET), `--token-file <f>` (default: first line of stdin), `--body-file <f>`, `--header "Name: value"` (repeatable), `--no-token` | Reads a grant and prints the presentation headers as JSON (DPoP proof, plus `Content-Digest` and an RFC 9421 signature for requests with a body or `X-BAP-Target-URL`), signed with this workstation's proof key. `--no-token` signs a token-endpoint DPoP proof only and cannot be combined with `--header` or `--body-file`. It does not authenticate its caller. |
| `bap grant key` | *(none)* | Prints the proof key's `jkt` and public key as JSON. |

`bap showcase [--client claude-code|codex|antigravity|copilot|opencode]
[--output <workspace-report.json>] [--without-hooks]` runs isolated diagnostic
fixtures. It is a developer diagnostic, not a requirement for ordinary telemetry.
`--without-hooks` omits the callback fixture without disabling defenses. The edge
cannot generate a control-plane verdict: its report marks attestation unavailable
until the authenticated control-plane diagnostic path is exercised. Fixture results
are marked diagnostic and cannot prove native endpoint acceptance or live coverage.

### 2.13 Lifecycle and Integration Commands

These commands normally run from launchers/hooks. Keep the BAP-supplied identity;
do not manufacture another session to evade policy.

| Command | Purpose |
|---|---|
| `bap review` | Review session decisions/performance. Aliases: `review-session`, `review-sessions`, `sessions`; `review recommend` opens the recommendation flow. |
| `bap adapter` | `cursor`, `gemini`, `browser`, `hook`/`plugin`, or `emit`; invoke without operands for adapter-specific syntax. Emitted/self-reported telemetry is not native interception proof. |
| `bap watch` | `[--pid <pid>] [--server <url>] [--session-id <id>] [--app-id <client>] [--instance-id <id>] [--detach]`; launcher-owned watcher/replay process. |
| `bap session-start` | `[--server <url>] [--session-id <id>] [--app-id <client>] [--instance-id <id>] [--pid <pid>] [--prompt <text>] [--hooks-disabled]`; the last option is restricted development behavior. |
| `bap session-end` | `[--server <url>] [--session-id <id>] [--reason <text>]`; end/report a session. Claude `Stop` is turn completion, not session termination. |
| `bap session-telemetry` | `[--server <url>] --kind start\|heartbeat\|prompt\|response\|end`; reads valid JSON up to 1 MiB on stdin. Current helper retains failed prompt deliveries, but does not durably queue every other kind; its HTTP status is in the returned JSON and is not necessarily the process exit status. |
| `bap policy-setting prompt-capture` | Print the effective signed setting; does not change it. |
| `bap serve` | `[--socket <path>] [--allowed-hash <sha256,...>]`; start the local attestation transport server, default socket `/tmp/ltd.sock`. |
| `bap attest` | `[--socket <path>] [--timeout <seconds>]`; client for local attestation/OBO transport, default timeout 5 seconds. Distinct from control-plane binary-image verification evidence. |
| `bap help` | Top-level usage. Aliases: `-h`, `--help`. |
| `bap sensitive-path --target <path>` | Print `yes` or `no`: whether an agent's change to this file needs a person. Used by the Claude hook. |

**Sensitive paths.** An agent's change to a CI file needs a person: `.github/workflows/`, `.github/actions/` and
`CODEOWNERS` (also in `.github/` and `docs/`), at any depth, and any move or deletion of `.github` itself.

- A file edit raises an approval request. `bap zsp approve <id>` covers later edits to that one file for the rest
  of the session; `--once` covers one change.
- A shell command that changes such a file is handed to the developer, or with handoff off is approved per command.
  `bapsh` refuses one that reaches the file through a variable or a `cd`.
- The MCP write tools refuse these files; the agent uses its own edit tool.
- Files BAP protects (instruction files, policy, hooks) stay refused. Step-up auto-approve never covers either.

Not covered: code that runs, including tests and builds that need no approval, can still change these files; a
connector tool approved by name can write any file; Git commands that rewrite files (`checkout`, `merge`, `apply`)
are not screened; a PowerShell folder change to a computed path is not followed; a path containing `.env` or `.aws`
cannot be approved.

### 2.14 Agent Instance Identity (`bapedge identity`)

Every agent process tree gets its own identity, its own Ed25519 key and its own
grants. See [ADR-013](adr/ADR-013-Agent-Instance-Identity.md). Instance keys live
only in the memory of `identity serve`. The service attributes each caller from the
operating system's connection table, not from anything the caller sends. Assurance is
`process` (same OS user, no isolation). Tested on Windows 11 and on Ubuntu under WSL2, with
`scripts/identity_linux_check.py` run in CI; platform differences are listed in [AGENT_API_ACCESS.md](AGENT_API_ACCESS.md#6-platform-notes).

| Command | Purpose |
|---|---|
| `bapedge identity serve` | `[--listen 127.0.0.1:0] [--controlplane <url>] [--credentials <file>] [--binary-hash <sha256>] [--addr-file <file>]`; run the on-host identity service. `--listen` must be a loopback address. Prints its address. |
| `bapedge identity run` | `--definition <name> [--env <NAME>]... [--addr <host:port>] -- <command...>`; register a new instance and run the command as its root process. Every descendant is that instance. Sets `BAP_IDENTITY_ADDR`. Only these forms get an identity: `powershell -NoProfile -File <script.ps1>` (or `pwsh`; `-NonInteractive`, `-NoLogo` and `-ExecutionPolicy <value>` may also precede `-File`), `python -I <script.py>`, `node <script.js>` (`.mjs`, `.cjs`), or a native program an administrator added. Shells, other interpreters, batch files, `#!` scripts, and links or copies of them are refused. A script nobody has approved files a request; a program nobody added cannot. A changed file is refused and marked as changed. The agent gets a built environment: what a program needs, plus names given with `--env` (or `BAP_PASS_ENV`), which its approval has to list. Variables that change what code runs are refused. |
| `bapedge agent` | Linux. `[--name <definition>] [--gateway http://127.0.0.1:<port>] [--allow <host>]... [--read <path>]... [--env <NAME>]... [--workspace <dir>] [--addr <host:port>] -- <command...>`; `identity run` inside a bubblewrap sandbox: workspace-only files, no network except the gateway and any `--allow` hosts. Revoking the instance stops its processes. Refuses to run without bubblewrap. Windows only, experimental: `[--no-children]` starts the agent so that it can start no programs. |
| `bapedge run` | `[--request-registration] <program> [args...]` runs a program under governance. An approved program gets a `spiffe://` identity. An unknown one asks to be registered and, until an admin approves it, runs restricted (Windows): a `local:` ID, no identity, no network but its model, the project folder only and no child programs. `-- <command>` is the plain sandbox. |
| `bapedge identity spawn` | `--definition <name> -- <command...>`; from inside an instance, register a subagent whose parent is the caller's instance. A child is never above its parent's assurance. |
| `bapedge identity fingerprint` | `<path>`; print a native program's path and SHA-256, which an administrator adds on `/agents` so that it may run as an agent. |
| `bapedge identity scan` | `<dir>...`; list scripts, native programs and batch launchers under those folders as JSON (paths and hashes only), for an administrator to import on `/agents`. It approves nothing. |
| `bapedge identity whoami` | `[--wait <duration>]`; print the caller's instance ID, definition, key thumbprint and assurance. Refuses a caller that is not inside an instance. |
| `bapedge identity grant` | `--action <a> --resource <r> [--max-uses N] [--session <id>] [--audience <aud>] [--addr <host:port>]`; request a grant bound to the caller's own key. |
| `bapedge access request` | `--action <a> --resource <r> --why <text> [--for 1h]`; a running agent asks, for at most 8h, for one exact operation no grant rule permits it or its subagents. It grants nothing: a signed-in administrator approves, denies or revokes it on the `/agents` page, and by default may not approve their own request. A forbid rule, blocked role, scope or kill switch still refuses. |
| `bapedge identity present` | Sign a proof for a grant with the caller's key (also used by `bapedge grant present` inside an instance). Refuses a grant bound to another instance's key. |
| `bapedge identity cloud exec` | `--gateway <url> [--addr <host:port>] -- aws <args>`; runs one AWS CLI command with its S3 list and read calls sent through the gateway. No AWS key is used. See [CLOUD_ACCESS.md](CLOUD_ACCESS.md). |
| `bapedge identity mcp` | `--gateway <url> [--addr <host:port>] [--log <file>]`; stdio MCP server for the agent, with tools `bap_list` and `bap_request`. Each call gets a one-use grant as the calling instance, is signed, and is sent to the gateway. See [AGENT_API_ACCESS.md](AGENT_API_ACCESS.md). |

The workstation key no longer mints or presents grants. The control plane issues only grants bound to a registered agent instance (`/api/v1/instances/grants`, or token exchange with the instance key; the workstation key and `/api/v1/grants/acquire` get 403), delegation needs an instance-bound parent and a registered child instance, and the gateway rejects any grant with no `instance` claim. `bapedge grant present` outside `bapedge identity run` refuses with "not inside an agent instance". Enrollment and `--no-token` proofs still use the host key. `bapedge delegate` cannot sign for an instance yet: start a subagent with `bapedge identity spawn` and request its grant with `bapedge identity grant`. Python SDK: `acquire_grant` outside an instance raises and names `bapedge identity run`. `bapedge identity run` starts the identity service if none is running.

**Upgrading to 1.16.0.** Approve script agents again: a script is now identified by its own contents, with its interpreter approved separately, so earlier script approvals no longer match. Agents no longer inherit API keys, proxy settings or custom certificates; name each one with `--env` or `BAP_PASS_ENV` and approve it. After replacing `bapedge`, run `bapedge login` again on each machine.

**Programs an agent starts.** A script or program an agent starts does not use the agent's identity. It gets its own, under the agent. Approved code takes its own role. Other code takes the agent's role as a local identity. Neither can do more than the agent.

**Enterprise and local identities.** An identity is `enterprise` only when all three are true: an administrator approved the code, it is in a trusted place, and you cannot change its file or folder. Every other identity is `local`. Administrators set trusted places with `GET` or `POST /api/v1/admin/trusted-places` and the body `{"places": ["C:\\Program Files\\Tools"]}`.

**Gateway decisions.** A gateway with central consumption also accepts an identity token in place of a grant. It checks the token and the proof, then asks the control plane at `/api/v1/gateway/decide` for each request. The agent holds no grant. If the control plane does not say yes, the request is refused. An S3 route still needs a grant.

**Calling the gateway from a program.** Start the service with `bapedge identity serve --gateway URL --audience URN`. The defaults are `BAP_GATEWAY_URL` and `urn:bap:gateway`. An enrolled machine uses its administrator's gateway. A launched agent gets `BAP_GATEWAY_LOCAL`. A program uses it as its base URL and sends a normal request. The service adds the identity token and the proof. It refuses a caller with no identity, a web page, and a body over 8 MB.

Gateway option: `bapgateway --identity enterprise` (or `BAP_GATEWAY_IDENTITY`) refuses local identities, for grants and identity tokens. The default is `any`. It does not change the MCP route, where a person signs in.

Gateway option: `bapgateway --min-assurance label|process|isolated|attested` rejects grants below that level.
Control plane: `GET /api/v1/instances`, `POST /api/v1/instances/revoke` (revokes the instance, its subtree and their grants). Instances are stored in the control plane's database, so they survive a restart.

### 2.15 History, Review, Self-Heal and Managed Mode

#### `bapedge history`

| Command | Arguments / Flags | Description |
|---|---|---|
| `bapedge history` | `[<session-id>] [--limit N] [--json] [--remote] [--suggest] [--no-suggest] [--audit-log <file>]` | Per-session timeline from the local audit ledger, including the recovery archives of events already uploaded. A session this machine has no record of is fetched from the control plane (`--remote` forces that). Shows how each action was authorised and, for rule or window approvals, the `approval_detail` (rule id, scope, who created it, expiry, request id). |
| `bapedge history --review` | `[--since 24h\|7d] [--json] [--audit-log <file>]` | Read-only review of everything that flowed through BAP: totals, refusals by cause, events by reporting layer, allowed actions by how they were authorised (`policy`, `manual_human`, `session_pattern`, `remembered_rule`, `auto_approve_window`), who approved and when, the rules and windows that approved actions, and **suspected misses** (`hook_silent`, `no_prompts`, `policy_expired`, `ledger_fragmented`, `fixture_in_ledger`, `hook_command_missing`, `heal_available`). It reads every ledger it finds, including `*.recovery-*.jsonl` archives, counts an event once, and says what it cannot see. |

`--since` takes a Go duration or days (`24h`, `7d`). The control plane serves the same review for the whole fleet at `GET /api/v1/admin/history/review?since=24h` (administrator view).

#### `bapedge mysessions`

| Command | Arguments / Flags | Description |
|---|---|---|
| `bapedge mysessions` | | Opens a one-time link, good for one minute, to a read-only page of this machine's sessions: actions and outcomes, never prompts or replies. Needs `bapedge identity serve` running; it does not start it. It proves the machine, not the person. |

#### `bapedge passkey`

| Command | Arguments / Flags | Description |
|---|---|---|
| `bapedge passkey enroll` | | Opens a one-time page, good for one minute, to add your approval passkey, using the workstation credential. The first passkey added this way approves nothing until an administrator confirms its code under Passkeys on the `/agents` page; then run `bapedge sync`. |

#### `bapedge heal`

Repairs what BAP itself left broken. Other components print `HEAL-nnn: <problem>` and tell you to run it.

| Command | Description |
|---|---|
| `bapedge heal` | Lists each problem and its fix. **Changes nothing.** Safe for an agent to run, so it can tell you what to do. `--json` prints the same list as JSON. |
| `bapedge heal --apply` | Makes the fixes. **Human only**: refused inside an agent session. Nothing is deleted: debris is moved to `<state>/quarantine/<time>/` with a `manifest.json`. Fixes to config (hook settings) also need the one-time terminal code that approvals use, keep the original file, and are skipped if the code is not confirmed. Each applied fix is written to the audit ledger with who ran it. |

| ID | Class | Problem | Fix |
|---|---|---|---|
| `HEAL-001` | config | A hook registered in a Claude settings file points at a file that does not exist, so that hook fails silently and its events are never recorded | Point it at `plugins\claude\scripts\bap-hook-adapter` with `--client claude --event <event>` when that adapter exists, otherwise remove the dead entry |
| `HEAL-002` | debris | Malformed files in `hook-evidence` (not JSON, over 64 KB, or missing session, event id or hook layer) that can never be recorded | Quarantine |
| `HEAL-003` | debris | A replay `*.cursor` file whose archive is gone | Quarantine |
| `HEAL-004` | debris | An approval request that expired undecided and is still on disk | Quarantine |
| `HEAL-005` | debris | `identity.addr` names an identity service that is no longer listening | Quarantine (`bapedge identity serve` writes a fresh one) |
| `HEAL-006` | config | A plugin's `bap-hook-adapter.exe` under the user `bin` folder differs from the installed `bapedge.exe`, so its hooks may run older rules (Windows) | Copy the installed program over it; the old copy is kept in quarantine |

`bapedge status` prints a `HOOK COMMANDS` section (does every registered hook point at a file that exists) and a `SELF-HEAL` section; `bapedge doctor` and `history --review` report the same IDs.

#### `bapedge managed`

| Command | Arguments / Flags | Description |
|---|---|---|
| `bapedge managed install` | `--server <control-plane-url> --interceptor <path> --policy <policy.cedar> [--clients claude,codex,copilot] [--allow-dev-build]` | Install the managed-mode integration. Needs Administrator (Windows) or root (Linux). |
| `bapedge managed verify` | `[--clients claude,codex,copilot]` | Verify the managed installation. Run as the ordinary governed user. |
| `bapedge managed uninstall` | *(none)* | Remove it. Needs Administrator or root. |

See `docs/managed-mode.md` for what managed mode does and does not protect against.

#### Audit sync (edge and control plane)

The daemon checks in with the control plane within seconds of starting and then every 30 seconds, announcing how many audit events it holds unsent, the oldest, the ledger tail hash and how many the control plane refused (HTTP 403). The control plane answers "none" or "sweep". It demands a sweep when an administrator asks, or when a connected workstation holds unsent events and has sent nothing for 5 minutes (at most once per 2 minutes). A sweep only uploads records the workstation already holds. Against a control plane without these endpoints the check-in is a no-op and the ordinary flush continues.

| Control plane route | Caller | Purpose |
|---|---|---|
| `POST /api/v1/audit/sync/hello` | workstation | Announce what is held unsent; receive `none` or `sweep` |
| `POST /api/v1/audit/sync/result` | workstation | Report a sweep: sent, remaining, error |
| `POST /api/v1/admin/sync/request` | administrator | `{"instance_id": "..."}` or `{"all": true}`; ask for a sweep |
| `GET /api/v1/admin/sync/status` | administrator (viewer) | Per workstation: `in_sync`, `backlog`, `sweep_requested`, `not_checking_in` |
| `GET /api/v1/admin/events` | administrator (viewer) | The dashboard **Events** tab: registrations, heartbeats, policy syncs, check-ins, sweeps, refusals, admin changes. In memory; a restart empties it |

#### Approvals: who approved, and how

`bapedge zsp approve <id>` needs a real terminal and a one-time code. Add `--session` to also allow that exact command shape (`go test` or `go vet`, in the folder named) for the rest of this session (default 4 h, at most 12 h; the rule is bound to one agent session, workspace and shell and cannot be reused elsewhere), or `--remember` for the exact command for several days. `bapedge zsp autoapprove on|off|status [--duration 1h]` opens a bounded, human-only window; policy denials and governance escalations are never covered by it. The approver is recorded as the operating-system username (`SUDO_USER`, `USER`, `USERNAME`, `LOGNAME`, then the account, then the home folder name, else `user-unknown`). Every allowed action in the ledger carries how it was authorised (`approval`) and, for rule and window approvals, `approval_detail`.

#### Running a development build next to an installed one

The installed `bapedge` is the one that governs the shell and approvals; a development build is run by hand from `bap-edge\dist\bapedge-dev.exe` and does not replace it.

```powershell
go -C bap-edge build -o dist/bapedge-dev.exe .   # needs a human approval each time
.\bap-edge\dist\bapedge-dev.exe status
.\bap-edge\dist\bapedge-dev.exe history --review --since 24h
.\bap-edge\dist\bapedge-dev.exe heal
```

Reports from a newer build read what the older build wrote (an approval with no recorded approver shows no name). Features that run in the daemon, such as the approver name on new approvals and the sync worker, only take effect in the build that is running.

Other aliases: `clean-sweep` → `sweep`, `subagent` → `delegate`, `dev` →
`dev-override`, `explain` → `why`, `deregister` → `logout`, `-v`/`--version` →
`version`. `__shim` is the internal in-sandbox egress relay, not a user entry point.

---

## 3. `bapcontrolplane` CLI Reference

The central policy authority, RFC 8693 STS token issuer, and audit repository (`bap-controlplane`).

### 3.1 Commands

```powershell
bapcontrolplane start [flags]       # Start the HTTP/TLS Central Control Plane server
bapcontrolplane stop                # Gracefully terminate running background instance
bapcontrolplane status              # Query status, health, port, uptime, and database metrics
bapcontrolplane restart [flags]     # Restart the Central Control Plane instance
bapcontrolplane enable              # Initialize environment, admin tokens, and state stores
bapcontrolplane serve [flags]       # Run server in foreground (alias for 'start --foreground')
bapcontrolplane version             # Display semantic version, git commit, and build info
```

**Local trial.** `start` defaults to production mode, which refuses to run without keys and a policy age. On your own
machine, from a source checkout, run `.\scripts\start_local_cp.ps1`: it keeps the signing secret and database
between restarts, so enrolled machines stay registered. Without a checkout use
`bapcontrolplane start --mode dev --policy <path>`. Without a policy file the server **allows everything**, and
without `BAP_SECRET_KEY` it signs with a new key at every start.

### 3.2 Flags & Options for `start` / `serve`

| Flag | Default | Description |
|---|---|---|
| `--port <p>` | `8080` / `$PORT` | Port for HTTP/TLS server. |
| `--detach`, `-d` | `false` | Run as detached background daemon. |
| `--foreground`, `--fg` | `false` | Run in foreground. |
| `--mode <prod\|dev>` | `prod` | Environment mode: `prod` (default; strict OTC, OIDC required) or `dev` (allows `register --dev`, which still needs the administrator token; local development only). An explicit `--mode` overrides `BAP_MODE` / `BAP_ENVIRONMENT`. Prod requires `BAP_SECRET_KEY` (32+ chars), `BAP_POLICY_SIGNING_SEED` (64 hex), `--policy-max-age` / `BAP_POLICY_MAX_AGE` and an absolute `--db`; otherwise startup fails. |
| `--demo-mode` | `false` | Enable synthetic demo data in the activity views (`?demo=true`). Also `BAP_DEMO_MODE=1`. Never in production. The destructive demo endpoints (`/sessions/reset`, `/demo/*`) were removed. |
| `--enable-simulated-endpoints` | *(no-op)* | **Deprecated.** The simulated SPIFFE, TPM, Landlock (not implemented) and eBPF (simulation only) endpoints were removed; the flag is accepted so old launch scripts still start. |
| `--db <path>` | `bap-controlplane.db` | Path to persistent SQLite database (`memory` for in-memory). |
| `--durable` | `false` | Commit authority and audit history to disk before acknowledging API calls (mandatory in prod). |
| `--admin-token <token>` | service credential directory | Administrative secret token for control APIs (`$BAP_ADMIN_TOKEN`). Generated credentials live under the service account’s OS configuration directory in `bap/controlplane/private`. |
| `--allow-remote-admin` | `false` | Allow non-localhost callers with valid admin token to execute admin APIs. |
| `--secret <key>` | auto-generated | HMAC signing secret for session tokens (`$BAP_SECRET_KEY`). |
| `--policy <path>` | Required in production | Production reads only this file and refuses startup if it is missing, unreadable, invalid or contains no rules. Development searches nearby paths when the flag is omitted and denies all access if no usable policy loads. |
| `--schema <path>` | *(embedded)* | Path to authoritative Cedar schema file. |
| `--trust-domain <dom>` | `bap.internal` | SPIFFE Trust Domain for agent workload identities. |
| `--ttl <minutes>` | `30` | Default grant TTL in minutes. |
| `--tls`, `--https` | `false` | Enable HTTPS/TLS (auto-generates dev certs if none provided). |
| `--tls-auto` | `false` | Request development self-signed TLS generation. |
| `--tls-cert <path>` | *(empty)* | Path to TLS certificate PEM file. |
| `--tls-key <path>` | *(empty)* | Path to TLS private key PEM file. |
| `--allowed-origins <origins>` | *(empty)* | Comma-separated browser origins for CORS (default: same-origin only). |
| `--oidc-provider <prov>` | `entra` | Enterprise OIDC provider: `entra`, `okta`, or `generic`. |
| `--oidc-issuer <url>` | *(empty)* | OIDC issuer / discovery URL. |
| `--oidc-client-id <id>` | *(empty)* | OIDC application client ID. |
| `--oidc-tenant-id <id>` | *(empty)* | Microsoft Entra tenant ID or Okta org. |
| `--oidc-allowed-domains <doms>`| *(empty)* | Comma-separated corporate email domains permitted. |
| `--min-edge-version <ver>` | *(empty)* | Enforce minimum edge client version. |
| `--pilot-roster <path>` | *(empty)* | Path to operator-assigned pilot roster JSON file. |
| `--initialize-authority` | `false` | Explicitly initialize a new durable authority (first start only). |
| `--policy-max-age <duration>` | `0` | Signed offline policy budget (e.g. `24h`; mandatory in prod). |

### 3.3 Read-API authentication & stream tickets

* **Admin-only read routes** (header `Authorization: Bearer <token>`, `X-BAP-Admin-Token`, or the dashboard cookie):
  `/api/v1/agents`, `/sessions`, `/audit/events`, `/audit/risky-events`, `/inspector/data`, `/sts/tokens`,
  `/sts/inspector`, `/principals`, `/saas/tokens`, and all `/api/activity/*` and `/api/v1/activity/*` reads.
  Missing credential: `401`. Wrong credential: `403`. Repeated bad credentials from one address: `429` with `Retry-After`.
* **No credential in the URL.** `?token=` and `?admin_token=` are not accepted on any route.
* **Streams** (`/api/activity/stream`, `/api/v1/activity/stream`): exchange the admin credential for a
  single-use ticket, then pass only the ticket.

```powershell
# 1. admin credential -> ticket (valid 30 s, single use)
Invoke-RestMethod -Method Post -Uri "$cp/api/v1/auth/stream-ticket" -Headers @{ Authorization = "Bearer $tok" }
# 2. open the stream with the ticket
"$cp/api/activity/stream?ticket=bap_stk_..."
```

* **Workstation reporting is a separate authentication path.** Session start,
  heartbeat, prompt, response and end routes require session/workstation identity;
  they are not anonymous just because they are called by edge agents. Resume and
  transcript handlers perform their own checks. `/health` and enrollment bootstrap
  have different rules. Consult the route/handler for the specific endpoint rather
  than treating an absent admin middleware wrapper as proof of anonymous access.
* **Removed:** `/api/v1/spiffe/*`, `/attestation/tpm-quote` and the simulated `/api/v1/sandbox/*` endpoints,
  the destructive demo endpoints (`/sessions/reset`, `/demo/exec-safe`, `/demo/exec-attack`, `/demo/fleet-scale`),
  and the simulated Google/GitHub login pages. `/auth/oauth/start` returns `503` when no provider client ID is configured.
* **Identity must be verified in prod.** In `--mode prod`, `/auth/oauth/google-complete` and `/github-complete`
  (typed-email forms) return `403`, and the Google/GitHub callbacks return `403` unless the provider returned a
  verified email. In `--mode dev` the placeholder identities (`developer@gmail.com` / `developer@github.com`) still work.
* **Dashboard token.** `start_inspector.bat` no longer puts the admin token in the URL; paste it at the dashboard's admin login prompt.

### 3.4 SIEM delivery

The control plane sends its audit log to one SIEM. Settings are environment variables. It needs durable
storage (`-durable`) and refuses to start with a SIEM and without it.

| Variable | Meaning |
|---|---|
| `BAP_SIEM_URL` | `https://host:8088` for a Splunk HTTP Event Collector, `syslog+tls://host:6514` for syslog (CEF). `http://` only for this machine. |
| `BAP_SIEM_TOKEN` | The collector token. Required for HTTPS, refused for syslog. |
| `BAP_SIEM_CA_FILE` | Optional PEM file with the receiver's certificate authority. |

* **Acknowledgment.** A collector with indexer acknowledgment reports *indexed*, one without it *accepted*.
  Syslog confirms nothing, and data can be lost when a connection drops: health shows **Not confirmed**.
* **Restart and outage.** The stored log is the buffer. A batch is sent again until it is taken, and none
  is skipped. A new URL receives the log from its first event.
* **Duplicates.** A batch can arrive twice. Each record carries `event_id`, `sequence` and `event_hash`;
  deduplicate on `event_id` in the SIEM.
* **Not sent:** command text, arguments, prompts, replies, error text, intent and free-text reasons.
  Sent: who (including email), agent, session, program, action, decision, grant and policy version.
* **Resources** are sent only for events the control plane or a gateway wrote, without query or user info.
  A secret inside a URL path is not detected. Workstation events carry no resource, because a workstation
  builds it from command arguments. A workstation's program is sent only as a plain name, without its
  directory.
* **Failures** show in Settings > Health, on each call, on Home and in the server log. They never block a request.

---

## 4. `bapdashboard` CLI Reference

Dedicated operator web console and telemetry inspector (`bapdashboard`).

### 4.1 Flags & Options

```powershell
bapdashboard [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-port <p>` | `8444` | HTTPS port for the standalone dashboard server. |
| `-control-plane <url>` | `https://localhost:8443` | Upstream BAP Control Plane base URL. |
| `-ca-cert <path>` | `$BAP_CA_CERT` | CA certificate file used to verify control plane TLS. |
| `-tls-cert <path>` | auto-discovered/generated | Dashboard certificate; otherwise look for control-plane certs, then generate `dashboard-cert.pem`. |
| `-tls-key <path>` | auto-discovered/generated | Paired private key; explicit cert/key options must be supplied together. |
| `-client-cert <path>` | *(empty)* | Optional mTLS client certificate presented to control plane. |
| `-client-key <path>` | *(empty)* | Optional mTLS client private key presented to control plane. |
| `-allow-remote-admin` | `false` | Allow remote dashboard clients to invoke administrative APIs. |

---

## 5. `bapgateway` CLI Reference

Zero-Trust Policy Enforcement Point (PEP) and egress reverse proxy (`bapgateway`).

### 5.1 Commands

```powershell
bapgateway start [flags]       # Start the Gateway PEP HTTP server
bapgateway stop                # Gracefully terminate running background instance
bapgateway status              # Query status, health, port, and upstream control plane
bapgateway restart [flags]     # Restart the Gateway PEP instance
bapgateway enable              # Validate configuration and connectivity
bapgateway serve [flags]       # Run in foreground (alias for 'start --foreground')
bapgateway version             # Display version and build info
bapgateway import-openapi -url URL -token-env VAR [-name NAME] [-out apis.json] openapi.json
                               # Write an --apis file from an OpenAPI or Swagger 2 JSON document
bapgateway secret set NAME     # Save an API's secret on this machine; the value is read from standard input
```

Run `secret set` as the account the gateway runs as. The folder is `BAP_GATEWAY_SECRETS_DIR`, or `secrets`
in the gateway's state folder, and only that account can read it. An environment variable named `NAME`
wins over the saved file.

### 5.2 Flags & Options for `start` / `serve`

| Flag | Default | Description |
|---|---|---|
| `--port <p>` | `9090` / `$BAP_GATEWAY_PORT` | Port for Gateway PEP server. |
| `--mode prod\|dev` | `prod` | `dev` relaxes only the TLS rules, for container networks on a test machine: plain HTTP on any listener and public URL. Audience and public URL are still required. |
| `--host <ip>` | All interfaces | In `prod`, plain HTTP requires a loopback IP. Other listeners need `--tls-cert` and `--tls-key`. |
| `--audience <id>` | `$BAP_GATEWAY_AUDIENCE` | Required and unique to the gateway. Set the same `BAP_GRANT_AUDIENCE` on the control plane. The shared default is refused. |
| `--public-url <origin>` | `$BAP_GATEWAY_PUBLIC_URL` | Required. Use HTTPS except for local loopback HTTP. |
| `--demo` | Off | Mount the sample finance and banking handlers. |
| `--detach`, `-d` | `false` | Run as detached background daemon. |
| `--foreground`, `--fg` | `false` | Run the gateway in the foreground. |
| `--controlplane <url>` | `http://localhost:8080` | BAP Control Plane base URL. |
| `--secret <key>` | *(empty)* | HMAC secret key for offline JWT verification. |
| `--consume` | `true` | Atomically consume single-use task grants via control plane on egress. With `false`, each gateway process accepts a grant once. |
| `--apis <file>` | `$BAP_GATEWAY_APIS` | JSON file of APIs to protect: backend URL, the env var holding its token, and which method and path patterns are which action. Unmatched requests are refused. Cannot be combined with `--backend-url`. See [AGENT_API_ACCESS.md](AGENT_API_ACCESS.md). |

The control plane keeps its admin token (`.bap-admin-token`), policy signing key and TLS pair in `bap/controlplane/private` under the OS configuration directory (`%APPDATA%` on Windows), never in the working folder. To turn grant rules on for an existing production install, set `BAP_ENFORCE_GRANT_RULES=true`. To run with them off for a while, sign an exception with `bapcontrolplane rules-exception --key <file> --until <RFC3339>`.

Set `BAP_GATEWAY_TOKEN` to the same value on the gateway and the control plane. Without it, or the administrator token, every grant consumption is refused.

---

## 6. `bapmcp` CLI Reference

Model Context Protocol (MCP) broker for Claude Code, Antigravity, Cursor, and Copilot (`bapmcp` / `bapedge mcp`).

### 6.1 Usage & Commands

```powershell
bapmcp --stdio                # Run stdio JSON-RPC 2.0 server (default when launched by agent)
bapmcp status                 # Inspect MCP configuration, policy rules, and audit status
bapmcp help                   # Display onboarding instructions and sample configs
```

### 6.2 Flags & Options

| Flag | Default | Description |
|---|---|---|
| `--stdio` | `false` | Run in stdio JSON-RPC 2.0 protocol mode. |
| `--server <url>` | from config | Central control plane URL for telemetry streaming. |
| `--session-id <id>` | auto-detected | Session identifier for grouping agent actions. |
| `--mode <enforce\|audit>` | from config | Enforcement mode: `enforce` (block violations) or `audit` (log violations). |
| `--policy <path>` | `./policy.cedar` | Path to local Cedar policy file. |
| `--audit-log <path>` | `.bapstate/audit.jsonl` | Path to audit log file in JSON Lines format. |

### 6.3 Exposed MCP Tools

* **`bap_execute`**: Evaluate command against Cedar invariants and execute inside sandboxed broker.
* **`bap_explain_policy`**: Dry-run evaluate Cedar policy without execution; returns decision and suggestions.
* **`bap_status`**: Inspect edge daemon health, active sessions, and local policy cache.
* **`bap_request_task_grant`**: Submit 4-Tuple Task Authorization Envelope (Who, AuthorizedBy, Intent, Ask) to mint ephemeral JIT TaskGrants.
* **`bap_zsp_status`**: Inspect agent's SPIFFE SVID principal, human owner binding, and active grants.
* **`bap_read_file`**, **`bap_write_file`**, **`bap_edit_file`**, **`bap_list_dir`**: Policy-governed workspace filesystem tools.

The current server exposes the nine tools above. `bap_report_request` is not an
implemented MCP tool; launcher/session reporting uses separate telemetry paths.

### 6.4 Client Configurations

**Claude Code:** register through its MCP configuration command rather than
inserting an MCP server block into the hook settings file:

```powershell
claude mcp add bap-zero-trust -- bapedge mcp --stdio
```

**Google Antigravity (`.antigravity/mcp_config.json`):**
```json
{
  "mcpServers": {
    "bap-zero-trust": {
      "command": "bapmcp.exe",
      "args": ["--stdio"],
      "env": {
        "LTD_SOURCE": "antigravity",
        "BAP_SESSION_ID": "sess-antigravity-active"
      }
    }
  }
}
```

**Cursor IDE (`~/.cursor/mcp.json`):**
```json
{
  "mcpServers": {
    "bap-zero-trust": {
      "command": "bapmcp",
      "args": ["--stdio"]
    }
  }
}
```

---

## 7. `cchook` & `bap-hook-adapter` Reference

Layer 1A In-Harness Native Hook Extensions (`cchook`, `interceptor`, `bap-hook-adapter`).

### 7.1 Architecture & Interception Events

`cchook` and `bap-hook-adapter` receive JSON payloads on standard input from agent harnesses during execution lifecycle events:

1. **`PreInvocation` / `UserPrompt`**: Captures user intent and prompts for continuous telemetry.
2. **`PreToolUse` / `PreToolExecution`**: Intercepts shell and filesystem tool calls (`Bash`, `exec`, `write_file`, `git`, etc.) *before* execution.
3. **`PostToolUse`**: Records exit code, output hash, and execution duration.
4. **`SessionStart` / `SessionEnd`**: Manages session enrollment, heartbeat monitors, and cryptographic cleanup.

### 7.2 `bap-hook-adapter` Execution

```powershell
bap-hook-adapter --client <claude|copilot|antigravity|opencode|codex> --event <PreToolUse|PostToolUse|PreInvocation|SessionStart|SessionEnd>
```

*(Or via edge CLI: `bapedge plugin adapter --client antigravity --event PreToolUse`)*

---

## 8. Part 2 – Internal BAP Developer Tooling

> **Note:** The commands below are for BAP core contributors and maintainers building from source.

### 8.1 Build & Package

| Script | Purpose |
|---|---|
| `build_binaries.bat` | Build all Windows binaries (`bap.exe`, `bapcontrolplane.exe`, `bapgateway.exe`, `bapmcp.exe`, `cchook.exe`) and deploy to testing paths. |
| `update_binaries.ps1` | `[-Version vX.Y.Z] [-AllowDevOverrides "true"\|"false"] [-HeadlessStepUp "true"\|"false"] [-SkipUserInstall]`. Builds `bapedge.exe`, `cchook` and the other binaries. **`-AllowDevOverrides` defaults to `"true"`**, which compiles in the `devoverride` tag so `bap dev-override on` works (local developer machines). Pass `"false"` for a release-style build. `-HeadlessStepUp "true"` compiles the test-harness-only step-up bypass (BAP-1096); never install or publish that build. |
| `install_bap_global.bat` / `scripts/install_bap_global.ps1` | `[-AllowDevBuild] [-Debug]`. Installs binaries and global hooks for all agents. It reads `bapedge version --json` and **refuses** a build with `allow_dev_overrides=true` or `headless_stepup=true` (exit 3) unless `-AllowDevBuild` is passed. `-AllowDevBuild` belongs to the installer, not to `update_binaries.ps1`. |
| `build_all_platforms.ps1` | Cross-compile release packages for Windows (`amd64`, `arm64`), Linux (`amd64`, `arm64`), and macOS (`darwin-arm64`, `darwin-amd64`). |
| `python scripts/build_wheel.py [--universal]` | Package Python wheel and source distribution (`bap-ltd`). |
| `python scripts/build_wheel.py --single-platform --no-sdist` | Build a native wheel for the current host. On Windows this packages the rebuilt Windows client; no source distribution is produced. |

**Build modes and which command to use**

| You want | Build | Install |
|---|---|---|
| Local dev machine, with `bap dev-override` available | `.\update_binaries.ps1` (default) | `.\scripts\install_bap_global.ps1 -AllowDevBuild` (run the `.ps1` directly if the `.bat` does not forward the flag) |
| Machine that runs real agents, approvals always enforced | `.\update_binaries.ps1 -AllowDevOverrides "false"` | `.\install_bap_global.bat` |
| Python end-to-end tests that need headless step-up | `.\update_binaries.ps1 -HeadlessStepUp "true"` | Do not install |

Why the installer refuses a dev build: a dev-override or test-harness build can be told to skip approvals,
and a global install puts that binary under every agent hook on the workstation, including agents. Check any
binary with `bapedge version --json` (`allow_dev_overrides`, `headless_stepup`). Agents may never run
`bap dev-override on`; it needs an interactive human.

The Windows updater now stops on every failed Go build and on binary-copy failure;
it cannot print successful completion after those failures. It also checks that the
rebuilt edge exposes the ZSP inbox. The wheel builder applies that safe help probe
to the native artifact and explicitly clears inherited build tags so test-only
headless approval cannot leak in through `GOFLAGS`. Cross-compiled artifacts are
not executed on the build host.
No build or package check opens an approval console, approves a request, or enables
auto-approval. Inspect an installed client safely with `bap zsp --help`.

### 8.2 Test Suites

**Windows local Python suite:** from the repository root, run:

```powershell
.\test_python.bat
```

This discovers every `test*.py` under `tests`, using the active `python` interpreter
and existing dependencies/binaries. It sets isolated BAP state and temporary paths,
uses the same development-server/content settings as the CI Python job, streams
output, and saves `output.log` plus `result.json` under `.bap/python-tests/<run>/`.
The command returns the suite's exit code; failed tests make it fail. Owned runtime
state is cleaned after execution; real enrollment state is not used. It does not
install dependencies, rebuild binaries, or enable developer override/headless mode.
Missing optional fixtures can still cause skips; inspect the final unittest summary.

Use `.\test_python.bat --require-wheel-tests` to require the packaging fixtures
that CI builds beforehand. Full CI parity also requires its matching prebuilt test
binaries and dependencies. For a focused retry:
`.\test_python.bat --pattern test_capability_claims.py`.

| Command | Purpose |
|---|---|
| `go test ./...` in `bap-edge`, `bap-controlplane`, `bap-gateway`, `cchook` | Unit and integration suites. |
| `go test -v -run TestZSP ./...` | Zero Standing Privilege and task grant tests. |
| `go test -v -run TestStepUp ./cmd` | Endpoint resolution and HITL step-up tests. |
| `python -m unittest discover -v tests` | Python integration and end-to-end regression suites. |
| `.\scripts\run_pilot.ps1 [-Quick]` | Automated end-to-end pilot runbook verifying all 5 defense layers. |
| `python scripts/check_cli_reference.py` | Check public edge dispatch commands and trust/pin/ZSP parser options for missing reference entries; does not execute privileged commands. |

### 8.3 Source Map and Review Limits

| Surface | Source |
|---|---|
| Native command/alias dispatch | [edge main](../bap-edge/main.go), [Python proxy](../bap/cli.py) |
| Trust and permissions | [trust.go](../bap-edge/cmd/trust.go) |
| Pin lifecycle | [pin.go](../bap-edge/cmd/pin.go), [pinning verifier](../bap-edge/internal/pinning/pinning.go) |
| ZSP and bounded auto-approval | [zsp.go](../bap-edge/cmd/zsp.go), [auto-approval CLI](../bap-edge/cmd/zsp_autoapprove.go), [engine](../bap-edge/internal/authz/zsp_engine_policy.go) |
| Boundary, egress and learning | [boundary.go](../bap-edge/cmd/boundary.go) |
| Launcher ownership | [Claude lifecycle](../bap-edge/cmd/claude_lifecycle.go), [other clients](../bap-edge/cmd/agent_lifecycle.go) |
| Server/dashboard/gateway flags | [control plane](../bap-controlplane/cmd/server/main.go), [dashboard](../bap-controlplane/cmd/dashboard/main.go), [gateway](../bap-gateway/main.go) |

This review checks command dispatch, parser syntax and implementation behavior. It
does not certify installed packages or native-host callback acceptance. The drift
checker detects missing entries; it cannot prove every description is semantically
correct. Runtime limitations called out above remain code issues, not documentation
fixes: trust session aliasing/JSON formatting, partial pin-operation success, legacy
automatic pin reconciliation, and incomplete retry handling in the direct
`session-telemetry` helper.
