# BAP Permission Policy (BAP-924 / BAP-925 / BAP-926)

> **Terms (2026-12-06).** In this document a *grant* is the signed credential a gateway or resource verifies
> ([Grants and permits](GRANTS_AND_PERMITS.md)). What this document describes, the single-use authorization the
> workstation broker issues for a command, is a **permit**. Stored names (`TaskGrant`, `grant_id`, `zsp grants`)
> still say "grant" for permits; read them as permits. The signed policy below is the only thing that decides
> allow, approve or deny; whether the broker can see a command completely only decides if it may issue the
> permit itself.

Native Write/Edit invocation accounting, bounded workspace edit permits, renewal
and human escalation are specified in [Native tool authorization](NATIVE_TOOL_AUTHORIZATION.md).
Generic grants remain single-use by default; duplicate callbacks are not extra edits.

How a request for permissions becomes a grant. Tool knowledge and risk decisions live in **data**
(`bap-edge/internal/authz/default_permission_policy.json`, optionally replaced by a signed
administrator override), not in Go `switch` statements. Hard safety invariants stay in code and are
never relaxable by policy.

## The model (Broker-mediated evaluation: PEP decides, agent does not self-authorize)

```
agent tool/command execution (bapedge exec / in-harness hook)
        |
        v  1. Hook/Broker intercepts raw tool call or shell command
        v  2. non-reliance + hard invariants (code)      credentials / policy assets permanently denied
        v  3. AST command & resource decomposition       actions & canonical resources extracted
        v  4. per (action, resource) decision (policy)   allow | approve | deny (most restrictive rule wins)
        v  5. Automated Resolution (Broker-Mediated ZSP, BAP-1108):
              - tier allow:   Broker automatically mints bounded TaskGrant (HMAC signed) and executes
              - tier approve: Broker directly registers HITL request (req-xxxx) in inbox & prompts developer;
                              Agent is explicitly told NOT to run bapedge zsp authorize
              - tier deny:    Broker rejects with permanent policy denial
```

| Tier | Meaning |
|---|---|
| `allow` | auto-minted by broker, no human, no agent `zsp authorize` loop |
| `approve` | broker raises pending HITL request (`req-xxxx`), minted only with verified human terminal challenge |
| `deny` | never grantable, **not even with human approval** (credential access, secrets, protected policy assets) |

Unknown actions fall to `default_tier` (`approve` or `deny`; `allow` is rejected at load time).

## Automatic command-batch authorization

Recognized routine command batches can request their own exact, single-use grant
inside the broker after Cedar/invariant checks. Every actual effect must be allowed
by policy; push or another approval-required effect is never added automatically.
Existing suitable grants are reused. Automatic grants expire within 30 seconds and
bind the command text, workspace, session/principal, and permission-policy version.
The hook precheck does not consume the grant; broker execution checks all operations
and consumes one use atomically for the whole invocation.

**One decision, one ceiling (2026-12-06).** The policy alone decides allow, approve or deny.
The broker adds one question: can it see every effect of the command? It cannot when the
command has a backtick, `$`, a subshell, group or line break outside quotes (parentheses
inside quotes, as in `fix(scope): text`, are fine); runs an interpreter or script
(`dev:python:exec`, `dev:go:run`, `dev:node:*`, `dev:package:run`); publishes, deletes or
uses the network; or carries a flag that hides an effect (`--output`, `--ext-diff`,
`--exec`, `git -c`, `rebase -i`). Those need a human even when policy says allow. Everything else
is a candidate, so local git work (commit, checkout, switch, merge, rebase, restore, stash,
cherry-pick, revert, pull from a named remote) and build or test commands (`go test`, `cargo test`,
`mvn test`, ...) get a permit by themselves when the `git-local`, `git-sync` and `build-test`
toggles allow them, and ask again the moment an administrator sets a toggle to `approve`.
Never automatic, whatever the policy: push, `reset --hard`, `clean`, `rm`, `branch -D`, discarding
`restore` or `checkout`, `tag`,
`git config`, remote changes, URL remotes, clones. `bapedge policy test "<command>"` shows the
verdict (`AUTO-PERMIT`, `NEEDS-APPROVAL`, `DENIED`) and the reason without running anything.
Implementation: `automaticBatchChecks`, `autoGrantCeiling` and `ExplainCommand` in
`bap-edge/internal/authz`.

For example, `git status; git log --oneline -n 10` can proceed without an agent
authorization round trip. A grant for `git:status` cannot authorize `git push`, either
alone or appended to status. See [command-batch authorization](COMMAND_BATCH_AUTHORIZATION.md)
for the scope-check walkthrough, conservative syntax limits, strict-mode settings,
revocation semantics, and regression-test interpretation. Policy tiers and ceilings
continue to apply; automation does not convert `approve` or `deny` into `allow`.

## Rule semantics

* `match`: `path.Match` globs over the lower-cased action. `:` is an ordinary character, so
  `cli:*:exec` matches `cli:python:exec`.
* A rule **without** `resource_match` applies to in-workspace resources only (`boundary_prefixes`),
  unless `"scope": "any"`. So `git:status` on `workspace://current` is allowed, but `git:status` on
  `system://local` hits the default tier and needs approval: an agent can no longer widen its own
  boundary by re-requesting with a bigger `--resources`.
* A rule **with** `resource_match` applies only to resources matching one of those globs
  (destination-aware rules).
* **Most restrictive matching rule wins** (`deny` > `approve` > `allow`). Therefore a broad
  "network needs approval" rule would beat a narrower "this host is fine" rule. Write exceptions so
  the broad rule does not also match them, for example approve only the mutating methods and
  allow-list reads:

```json
{ "id": "net-reference-get", "tier": "allow",   "match": ["http:get"],
  "resource_match": ["https://www.cnn.com/*"] },
{ "id": "net-writes",        "tier": "approve", "scope": "any",
  "match": ["http:post", "http:put", "http:patch", "http:delete"] }
```

  GET to the allow-listed host runs without a prompt; POST/upload anywhere, and GET to unknown hosts,
  still require a human. (The shipped default allow-lists no hosts: `http:*` needs approval until an
  administrator adds destinations. Note the *execution-time* Cedar rules and gateway PEP still gate
  raw `curl`; aligning them is BAP-924 follow-up work.)
* `ceiling`: `max_uses_per_grant`, `max_ttl_seconds` (requests are clamped, reported as narrowing)
  and `max_mints_per_session` (hard stop, `ErrMintCapExceeded`). The top-level values are the
  **default class: single-use, 300 s** (BAP-1102). Optional `classes` carve out bounded exceptions:

  | class | actions | max uses | max TTL |
  |---|---|---|---|
  | default (`single_use`) | everything else: exec, interpreters, network, publish, delete, packages | 1 | 300 s |
  | `inspection` | `git:status/log/diff/show/branch`, `fs:file:read`, `fs:dir:read`, ... | 10 | 300 s |
  | `workspace_edit` | `fs:file:write`, `fs:file:edit`, `fs:write` on `workspace://current` only | 25 | 600 s |

  A grant that mixes classes gets the **strictest** limits (an edit plus a push is single-use), a
  class with `resource_match` never applies outside it, and an override without `classes` keeps
  working (its grants are labelled `multi_use`). Each grant records its `grant_class`, and every use
  still produces its own lineage proof. A multi-use edit grant limits time and blast radius; it does
  not narrow *which* workspace files may be written (path-scoped edit grants are follow-up work).
  Auto-approve (BAP-1100) never raises a ceiling.

* `no_auto_approve` on an approve-tier rule (BAP-1104) means step-up auto-approve can never satisfy it.
  The default policy sets it on `approve-destructive-and-admin` (delete, drop, admin),
  `approve-git-push`, `approve-git-rewrite` (`reset --hard`, `clean`, `rm`, `branch -D`, `restore` except
  `--staged` alone, checkout of files, and forced checkout or switch; `checkout <name>` with no file
  extension or trailing slash counts as a branch) and
  `approve-network-egress`, so those always need a real human even while auto-approve is on, and none
  of them can be remembered. A mixed ask is refused as a whole.
* `..` anywhere in a resource is never considered in-boundary.
* **Program exceptions** (control plane, "Program exceptions") let one exact program file, matched by
  SHA-256 and kept outside the workspace, run without the approval that unknown programs need. They lift
  nothing else, and BAP does not check what the program then does. Update BAP on
  every machine before adding the first one, or older versions reject the signed policy and fail closed.
  See [the design](superpowers/specs/2026-12-26-program-exceptions-design.md).

### Variables in front of a command

`NAME=value program args` is judged as `program args`: it needs the same actions and approval as the
command without the prefix. `$(...)` inside a value is judged as a command of its own, and a value
naming a credential file is refused. A statement that only sets variables is a read. A path that
contains `=`, such as `./a=b.sh`, is a program.

A quoted program name (`"python" x.py`) is judged as the program. Quoted text counts as output only
when it stands alone or cannot name a program, so a PowerShell expression such as `"a" + "b"` asks
for approval.

A program named by a variable or substitution needs `cli:variable-program:exec`, which a developer
approves. This applies when the shell is `bash`, `sh` or `zsh` (or `auto` outside Windows) to any
statement beginning with `$` or a backtick, and in every shell to `& $x`, `& (...)` and `. $x`.
Approval is needed even for a harmless one such as `& $git status`. `bapsh` checks the program after
expanding the variable instead.

In PowerShell, the command on the right of `$x =` (also `+=` and the like, inside `(...)` or
`@(...)`, and later pipeline stages) is judged like the command alone. Numbers, quoted strings,
variables, hashtables and drive paths without an extension are values.

Known limits:

* Method calls run code and are still read as expressions: `[System.IO.File]::Delete("a")`,
  `$item.Delete()`, with or without an assignment. So are commands inside hashtable values.
* The variables themselves are not judged. One such as `PATH`, `LD_PRELOAD` or `GIT_EXTERNAL_DIFF`
  can change what an allowed program runs, and needs no extra approval.
* The shell has to be known. A POSIX command sent as `auto` on Windows, or by a caller that declares
  no shell, is not covered unless it uses `&` or `.`.

Tests: `go test -C bap-edge ./internal/authz -run "Assignment|Quoted|Variable"` and
`go test -C bap-edge ./cmd -run TestExecAssignmentPrefix`.

### MCP tools

`bap_execute` spends no task grant, so it runs only commands that inspect the workspace and refuses
the rest with the `bapedge exec` route to use. Like the broker, it does not refuse them in audit mode
or under a developer override. `bap_write_file` and `bap_edit_file` refuse BAP's protected assets as
well as credential files and paths outside the workspace; they do not consume a grant either.

With the standalone `interceptor` hook, an allowed `bap_execute` command appears to be rewritten into
a `bapedge exec` call, which this rule then refuses, including for inspection. Not tested.

Tests: `go test -C bap-edge ./internal/mcp -run "Inspection|Protected"`.

## Overriding the policy (human operator only)

```bash
bapedge zsp policy-sign --file my-policy.json
```

Validates the document (strict: unknown fields, bad patterns, `allow` default and wildcard narrowings
to wildcards are all rejected), copies it to `<zsp dir>/permission-policy.json` and writes an HMAC
signature with the workstation PEP secret. At every mint the override is verified; a missing or
invalid signature is a **hard error** (minting stops), never a silent fallback to the default.
`policy-sign` refuses to run inside an agent session (`BAP_IN_BROKER`, or any agent-identifying
environment).

## Permission toggles (control plane owned)

An administrator decides which kinds of action need approval from the control plane, and every
workstation follows what it receives. The shipped rules are grouped into switches; each switch is
**allow**, **approve** (a person approves each time) or **deny**.

| Toggle | Default | Covers |
|---|---|---|
| `git-local` | allow | checkout, switch, merge, rebase, commit, stash, cherry-pick, revert, restore, worktree |
| `git-sync` | allow | fetch / pull from a configured remote (a URL or path is always approved) |
| `git-rewrite` | approve | `reset --hard`, `clean`, `rm`, `branch -D`, discarding `restore` and `checkout`, forced `switch` |
| `git-push` | approve | `git push`, changing remotes, writing git config (aliases, hooks) |
| `workspace-edit` | allow | create and edit files in the workspace |
| `build-test` | allow | build and test commands |
| `interpreters` | approve | bash, python, node and unclassified programs |
| `network-egress` | approve | outbound network |

Presets: `balanced` (defaults), `developer`, `push-only` (everything free except `git push`), `strict`.
Credentials, secrets, policy files and BAP's own configuration are not switches and cannot be opened.

The control plane owns this policy. An administrator changes it on the control plane; enrolled
workstations only accept the signed result, and have no command, credential or file that changes it.

```
bapcontrolplane policy show                  # switches and their tiers (needs BAP_ADMIN_TOKEN)
bapcontrolplane policy set git-push allow    # allow | approve | deny, fleet-wide
bapcontrolplane policy preset push-only
bapcontrolplane policy reset
bapcontrolplane policy suggest --days 7

bapedge policy show                          # on a workstation: what is in force here (read only, no token)
bapedge policy test "git checkout x && git push"   # which rule decides each part
```

The control plane commands need the administrator token (`--admin-token` or `BAP_ADMIN_TOKEN`) and
are refused inside an agent session. `bapedge policy set|preset|reset` are refused on a workstation.
The same switches are in the v3 dashboard under
*Policies & human approvals* -> *What needs approval*. A change advances the policy version, is part of
the Ed25519-signed bundle (`permission_tiers=` line) and reaches machines on their next sync. A machine
that cannot verify its signed state falls back to the shipped defaults, never to a looser setting, and
editing the cached state locally is detected as tampering. Admin API: `POST /api/v1/admin/policy/settings`
with `permission_tier`, `permission_preset` or `permission_reset`.

### Command deny list

An administrator can forbid programs by name, fleet-wide, on top of the shipped policy:

```
bapcontrolplane policy deny-command certutil bitsadmin
bapcontrolplane policy allow-command certutil     # take it off the list
bapcontrolplane policy show                       # lists the denied commands
bapedge policy show                               # the same list, as this workstation received it
```

A listed program is refused outright: no approval or permit can run it. The name is matched on the
program actually run, ignoring path, case and `.exe`/`.cmd`/`.bat`/`.com`/`.ps1`, in every part of a
pipeline or chain, inside `$(...)`, and inside the shell wrappers described below. `iwr` and `irm`
count as `invoke-webrequest` and `invoke-restmethod`. The list survives presets and `policy reset`
and travels in the signed bundle.

The shipped Cedar policy already refuses `curl`, `wget`, `nc`, `ssh`, `certutil`, `bitsadmin`,
`Invoke-WebRequest` and `Invoke-RestMethod`. The deny list is for what a company wants to add.
`allow-command` only removes a list entry; it does not lift a shipped refusal.

Limits:
- It governs shell commands BAP sees. It is not a network or data boundary: a script or another
  program can do what a listed tool does.
- `sudo`, `timeout`, `xargs`, `Start-Process` and `find -exec` are not unwrapped.
- Workstations on an older `bapedge` build ignore the list. Rebuild the control plane and the edge.

### Shell wrappers are judged by what they run

`bash -c "git checkout main"`, `sh -c`, `pwsh -Command`, `cmd /c`, `env VAR=1 cmd`, `command`, `time`
and `nohup` are unwrapped (up to three levels) and every command inside is classified on its own; the
strictest decision wins, so a wrapper never loosens anything: `bash -c "git checkout x && git push"`
is gated because of the push. A wrapper that cannot be read with certainty (a script file, extra
words after the script, `$VAR` as a command, `eval`) stays one opaque interpreter run. `cd` inside the
workspace is inert; `cd ..`, `cd /abs` and `git -C <outside the workspace>` are not.

### Suggestions from the fleet's history

The control plane reads its own audit trail and, for the last N days, reports which switch costs
repeated approvals (candidates to loosen, with a replay of how many prompts the change would have
removed) and which allowed switch was used in sessions later blocked for tampering or credential
access (candidates to tighten). High-risk switches are shown for review and never recommended.
Suggestions carry canonical action names and counts, never command lines. They are read-only: a
person applies any change.

```
bapcontrolplane policy suggest --days 7   # also GET /api/v1/admin/policy/suggestions?days=7
```

The v3 dashboard shows the same list under the switches, with a button per suggestion that asks
before loosening.

## Human approval

`approve`-tier asks (and `--oob-approve`) now require a **real terminal on stdin and stderr** and a
freshly generated one-time code that the human reads from the terminal and retypes. A flag, a piped
`y`, a redirected stdin or a script cannot satisfy it. It never runs inside the agent broker.

Known limits (tracked in BAP-926): an agent that allocates its own pseudo-terminal and reads it back
could still answer; the approval proof is not yet a signature from a separate human-held key; the
pepper file is protected by OS file permissions and location (`~/bin/.bapstate/zsp`, BAP-920), not by a
separate trust boundary. The workspace-local `.bapstate\zsp\pepper.key` seen in older checkouts is a
legacy copy and should be deleted and the live pepper rotated.

## Repeated refusals: warning, halting, and what is not limited

An agent that is refused will often retry the same request in a loop. BAP answers every
refusal immediately and never waits for input. Two mechanisms react to repetition. Neither is a
general rate limiter, and neither changes policy. Source: `bap-edge/internal/authz/denial_breaker.go`
(BAP-936).

### Anti-spin circuit breaker (identical refusals)

| Identical refusals in 5 minutes | What the agent sees |
|---|---|
| 1-2 | Normal refusal with the next step |
| 3-4 | The guidance starts with an explicit `STOP: BAP has refused this exact request N times` notice |
| 5 or more | The agent turn is **halted**: the hook returns `continue:false` with a stop reason telling the developer a human decision is needed |

* The count is per **session** and per **identical** refusal, over a rolling 5-minute window. The
  window is `denialWindow`; the thresholds are `DenialWarnAfter = 3` and `DenialHaltAfter = 5`.
  Entries older than the window are dropped the next time a refusal is recorded.
* "Identical" means the same key. For `zsp authorize` it is the sorted actions and resources. For a
  ZSP refusal in the hook/plugin path it is the refusal text, the command, the tool name and the
  file path, lower-cased and hashed.
* From the halt threshold, a repeated `zsp authorize` for the same actions and resources is not
  submitted again at all. The agent gets a refusal that points to `bapedge zsp approvals`.
* Counters are local files under the ZSP state directory (`denials/<session>.json`, mode 0600). They
  are not sent to the control plane as a separate signal. The refusals themselves are audited as
  usual. A `ClearDenial` helper exists, but counters currently end by the window expiring.
* After a halt the developer decides: review `bapedge zsp approvals` or the refusal, then resume the
  agent with new instructions. Halting does not freeze the session or the workstation.

### Session threat label (broker commands only)

For commands that go through `bapedge exec`, every denied command in a session is counted
(`recordSessionDenial`, `bap-edge/cmd/exec.go`). From 2 denials the label is `ELEVATED` and from 4
it is `CRITICAL`. The only effect is a `[CORRELATED RISK EVENT]` warning added to the response.

* It does not halt, freeze or tighten anything, and it is not sent to the control plane.
* It has no time window or decay, and it counts every kind of denial together.
* It is stored in `.bap/risk_state.json` relative to the working directory, so it follows the
  folder rather than the session or the machine.
* Native-tool and hook refusals do not update it.

### Other bounds that are not rate limits

* `max_mints_per_session` is a hard stop on grant minting (`ErrMintCapExceeded`).
* The ceiling clamps uses and lifetime per grant by grant class; a single-use grant burns on first use.
* Identical pending approval requests collapse into one, so repeated asks do not flood the
  operator.
* Credentials and other `deny`-tier actions are never grantable, however often they are requested.

### Known limits (record them; do not rely on more than this)

* **No requests-per-time limit.** Nothing caps how fast an agent can ask or try.
* **Varied attempts are not halted.** Rewording a command, changing a flag or switching shells
  produces a new key each time, so the breaker never reaches its thresholds. Each attempt is still
  refused or still needs a human, but the agent is not stopped for the volume.
* **No automatic escalation.** A burst of different violations does not raise the session's risk
  tier, freeze the session, or notify the control plane. Freezing and quarantine are administrator
  actions (or follow missing heartbeats or hook tampering).
* The breaker works only where a BAP hook, broker or CLI sees the attempt. An action that reaches no
  BAP layer is not counted.

Tests: `go test -C bap-edge ./internal/authz -run BAP936` (per-session and per-key counting, the
STOP wording) and `go test -C bap-edge ./cmd -run TestE2E_RepeatedRefusalsAreStoppedNotSpun`
(the halt after repeated refusals).

## Grant Lifecycle, Lineage, and Cockpit UI Visibility

Grant-bearing operations use signed, bounded authority under ZSP. Default execution
grants are single-use; inspection and workspace-edit classes have the bounded
multi-use ceilings above. Automatic batch grants additionally bind the exact
command/workspace/policy. Do not assume every explicit grant has that batch binding.
Read and signed machine-effect exemptions are policy permissions, not consumed grants.

### 1. Acquisition Modes
* **Automatic batch**: the recognized batch path internally obtains a single-use,
  command-bound grant, at most 30 seconds. Unsupported build/test/shell syntax
  must not be described as automatically covered by this path.
* **Explicit policy allow**: an allowed request obtains a grant under its class
  ceilings without per-request human approval.
* **Manual approval**: the human reviews `bapedge zsp approvals` and runs
  `bapedge zsp approve <request-id>` in an independent terminal; the agent then
  retries the original operation before the minted grant expires.
* **Autoapprove pre-consent**: an eligible approve-tier request can be granted
  within a human-enabled bounded window. Hard denies, code-level escalation guards
  and `no_auto_approve` rules remain effective. This is distinct from policy allow.
* **Remembered command (Approval Coach)**: when approving, the developer may ask BAP
  to permit that exact command again for a limited time. Each use mints a single-use,
  command-bound grant. Denies and `no_auto_approve` rules remain effective. See
  [APPROVAL_COACH.md](APPROVAL_COACH.md).
* **Central stepup and recommendations**: central escalation records do not alone
  mint local ZSP grants; signed machine recommendations are persistent eligible
  effect exemptions, not temporary approval/resume.

### 2. Lifecycle States
* **`ACTIVE`**: Valid signed grant with remaining uses before expiry/revocation;
  local grants are persisted, not merely waiting in memory.
* **Used / burned**: each authorized consumption reduces the budget; exhausted
  single-use grants cannot be reused. Authorization consumption and successful
  child completion are separate evidence. Multi-use grants remain bounded by
  remaining uses, TTL, scope and revocation; do not label their first use burned.
* **`EXPIRED UNUSED`**: TTL lapsed without execution. Retained in historical ledger for forensic auditing.

### 3. Multi-Agent Principal Attribution
Grants record:
* `AgentPrincipalSVID`: e.g. `spiffe://bap.local/.../agent-<client>-<id>`
* `ClientType`: `antigravity`, `claude-code`, `codex`, `copilot`
* `DelegationType`: `policy_automatic_batch`, `automatic`, `manual`

### 4. Visibility in CLI, Control Plane, and UI
* **CLI**: `bapedge zsp status --all` and `bapedge zsp grants` report active, burned, and expired grants with receipts and executed command lineage.
* **API**: `/api/v1/sts/tokens` and `/api/v1/sessions/transcript` aggregate ZSP grants.
* **Dashboard Cockpit UI**:
  * **Session Conversation Drawer (`dConvo`)**: Top-level **Zero Standing Privilege (ZSP) Task Grants** card displaying Principal, Agent, Acquisition Mode, Scope, Lifecycle Status, and Command.
  * **STS & OBO Inspector (`viewOBO`)**: Fleet-wide **Zero Standing Privilege (ZSP) Agent Execution Grants** table.
* **Story Ledger (`Show-BapStory.ps1`)**: Scene 1 outputs distinct Grant Cards linking requests, grants, burned statuses, and tamper-evident audit receipts.

## Behavior changes versus the previous engine

* `repo:*` narrows to `repo:read` only (previously `repo:read,repo:push`).
* Interpreters, unknown `cli:*:exec`, `git push`, deletes/drops/admin, `http:*`/`net:*` and any
  out-of-workspace resource need approval; credential actions are denied outright.
* The hardcoded fallback signing secret is removed. An engine without a secret refuses to mint or
  consume (`ErrSigningSecretMissing`).
* `BAP_INSECURE_SKIP_VERIFY` no longer disables TLS verification for non-loopback hosts
  (`bap-edge/internal/httptransport/client.go`).

## Tests

| Layer | Command | Covers |
|---|---|---|
| Unit | `go test -C bap-edge ./internal/authz` | policy parsing/validation, tier precedence, boundary, destination rule, signed override lifecycle, ceiling |
| Regression | same package, `TestEscalation_*` | each behavior from the Claude Code calls report (interpreter mint, `system://local` widening, wildcard push, mint cap, hard-deny, empty secret) |
| End to end | `go test -C bap-edge ./cmd -run TestE2E_` | real `RunZSP` CLI + real hook decision path: replay of the report, scripted `--oob-approve`, in-broker refusals, `policy-sign`, mint cap via signed override, tamper fail-closed |
| Whole suites | `go test -C bap-edge ./...` and `go test -C cchook ./...` | no regressions |
