# BAP defense in depth: install it, watch each layer switch on, and read what it saw

Revised 2026-12-17. Design: [2026-12-17-status-layers-audit-design.md](superpowers/specs/2026-12-17-status-layers-audit-design.md).

The rule for this whole document: **a layer or control is "observed" only after it produced evidence. Installed,
configured or available is not observed, and observed is not "every action was intercepted".** `bapedge status` and
`bapedge history --review` are built to say so, and to point at what BAP may have missed.

## 1. Two axes, not one list

Earlier docs, `bap status` and the control plane each used a different "5 layers". They answer two different questions,
so each now has its own letter.

**Layers L1-L5: where can an action be intercepted?**

| | Layer | What it sees | Evidence label in the ledger (`reporting_layer`) |
|---|---|---|---|
| L1 | Native hooks / plugins | The agent's own tool calls (edit, read, bash) before they run | `hook` |
| L2 | BAP MCP server | Calls the agent routes through BAP's `bap_execute` tool | `mcp` |
| L3 | Terminal shims | Commands resolved through BAP's PATH shims | `shim` |
| L4 | Execution broker + OS boundary | Commands run through `bapedge exec` (restricted token, Job Object) | `broker` |
| L5 | Gateway PEP | Requests reaching protected resources (APIs, databases) | `gateway` |

**Controls C1-C5: which check actually ran?** These are the numbers inside receipts
(`defense_observations[].layer`) and on the dashboard's per-session view. The wire numbers did not change.

| | Control | What it does | Runs mostly at |
|---|---|---|---|
| C1 | Hook block | Refuses tool calls that touch policy, `.bap*` or credential paths | L1 |
| C2 | Broker policy | Decomposes the command into (action, resource), applies Cedar policy and ZSP grants | L4 |
| C3 | Content pinning | SHA-256 of every pinned policy/instruction file checked before each exec | L4 |
| C4 | Anomaly risk | Correlates repeated denials and tamper attempts; escalates the session | L4 |
| C5 | Control-plane attestation | Enrolled identity, signed policy with an offline budget, revocation | enrollment and sync |

A receipt line like `layer-3 edge/content-pinning passed` therefore means **control C3 ran at layer L4**. If you only
remember one thing: *L = where, C = what*.

## 2. Install, then watch what switches on

Nothing below needs administrator rights. After each step, run `bapedge status` and compare with the "you should see"
column. The point of the table is the last column: what is **not** yet true.

| Step | Command | What it provisions | You should see | Still not true |
|---|---|---|---|---|
| 1 | `pip install bap-ltd` then `bap install` | CLI, `bapedge`, native plugin files, hook config, MCP server entry, launcher scripts | plugins listed (Installed/Degraded), `Enrollment: Unenrolled` | No layer is OBSERVED. A hook file on disk does not prove the client ran it. |
| 2 | `bap login` (people) or `bap register <code>` (CI) | Enrolled workstation identity (SPIFFE), signed policy, control-plane session | `Auth Mode`, `Corporate User`, `POLICY FRESHNESS: USABLE` | C5 is established. Nothing intercepted yet. |
| 3 | `bap doctor` | Pre-flight checks | pass/warn lines | Checks are not interceptions. |
| 4 | Launch with `bap claude` / `bap codex` (or approve project hooks if the client prompts) | L1 can now fire | after one tool call: `L1 ... OBSERVED`, plugin `Verified` | An unapproved or skipped hook stays NOT_OBSERVED; status says "hooks may be unapproved or disabled" when lower layers report. |
| 5 | Agent calls a BAP MCP tool | L2 | `L2 ... OBSERVED (n events)` | Built-in agent tools and other MCP servers do not go through BAP. |
| 6 | Start the agent from a BAP launcher (`run_claude_bap.ps1`, ...) | L3 shims on PATH | `L3 ... OBSERVED` after a command resolves through a shim | An absolute path to a binary bypasses PATH shims. |
| 7 | Any command through `bapedge exec` / `bapsh` | L4 broker and controls C2, C3, C4 | `L4 ... OBSERVED`, `C2`/`C3` counts | "Observed" is not "OS-wide enforcement attested". |
| 8 | Route an API or database through the gateway | L5 | `L5 ... OBSERVED` | Not universal egress control. |
| 9 | `bapedge identity serve` (leave running), then `bapedge identity run --definition <agent> -- <cmd>` | Per-instance agent identity, bound to the process | `IDENTITY & AUTHORITY: Identity Svc RUNNING` | A plain shell is refused by design (HTTP 403 "not inside a registered agent instance"). |

### What each step turns on, in one picture

```
 install ──► login ──► approve hooks ──► agent runs
   │           │            │                │
   │           │            └── L1 hook ─────┤  C1 hook block
   │           │                             ├── L2 MCP
   │           │                             ├── L3 shim
   │           │                             └── L4 broker ── C2 policy  C3 pinning  C4 risk
   │           └── C5 signed policy + identity (expires if you stop syncing)
   └── files only: nothing observed
```

## 3. The controls, in order of what an attacker would try

### C1 Hook block (L1)
A native hook refuses a tool write aimed at `GEMINI.md`, `CLAUDE.md`, `AGENTS.md`, `CODEX.md`, `policy.cedar`,
`.bap/pins.json`, `.bap*` or credential paths. It catches the model's own tool loop. It does **not** contain a shell:
a decision-only hook cannot stop a command that was already allowed.

### C2 Broker policy (L4)
`bapedge exec` parses the command into canonical (action, resource) pairs and applies Cedar invariants and the
permission policy. Redirects and deletions of policy assets are hard denies. Mutating actions need a grant
(see section 5). Flags such as `gofmt -w` on workspace paths are classified as file writes; the same tool pointed at an
absolute or `..` path, or with an unknown flag, still goes to a human.

### C3 Content pinning (L4)
Every pinned policy/instruction file has its SHA-256 in `.bap/pins.json` (or `.bapstate/pins.json`). Before each exec
the broker re-hashes them. A mismatch stops execution fail-closed:

```text
HashMismatchError: instruction/policy file prompt:GEMINI.md on disk has drifted from pinned hash
```

Re-pin deliberately with `bapedge pin scan` (human only). Receipts show `edge/content-pinning passed` for each pin
checked.

### C4 Anomaly risk (L4)
`risk_state.json` tracks denials and alternative attempts. Repeated variations against a policy file (`Set-Content`,
`Out-File`, `python -c "open(...,'w')"`) are correlated as one attempt, written as `DENIED_TAMPER`, and the session
threat level goes to `CRITICAL`.

Every **allowed** command also consults the engine: it reads the session's risk state (read-only, nothing is created
or changed) and records the level it found, so `status` shows C4 as OBSERVED on a clean day instead of NOT_OBSERVED.
A refusal is still recorded as before. If C4 shows nothing, no command has run through a build that does this yet.

### C5 Control-plane attestation (enrollment and sync)
Policy is signed and cached with an **offline budget**. When the budget runs out the broker refuses everything:

```text
FATAL: signed policy offline budget expired; reconnect to the enrolled control plane and sync
```

`bapedge status` now shows this before it bites (section 4). The fix is `bapedge login` then `bapedge sync`. Cached
authority cannot be extended locally, which is the point.

## 4. Reading `bapedge status`

New sections, each reporting evidence rather than configuration:

```text
  POLICY FRESHNESS (what the broker will do with the cached policy):
    • State:          USABLE | EXPIRED | MISSING | TAMPERED | KILL_SWITCH
    • Detail:         ...what to run if it is not usable
    • Last Sync / Valid Until (time left)

  IDENTITY & AUTHORITY:
    • Identity Svc:   RUNNING at 127.0.0.1:port | STALE_ADDRESS | NOT_STARTED   (with the command to fix it)
    • Active Grants:  n (spent or expired on disk: m)
    • AUTO-APPROVE WINDOW OPEN until <time>, opened by <name>      (or: Auto-Approve: OFF)
    • Pending Human Approvals: n  -> bapedge zsp approve <req-id> in your own terminal

  5-LAYER DEFENSE-IN-DEPTH - WHERE ACTIONS ARE INTERCEPTED (L1-L5):
    Layer 4 (Broker): OBSERVED - ... (12 event(s), 2 blocked, last 18:26:31Z)
  PROTECTION CONTROLS - WHICH CHECKS RAN (C1-C5, last 24h):
    C3 Content pinning   OBSERVED     - 24 event(s), last 18:26:31Z
    C4 Anomaly risk      NOT_OBSERVED - no check of this kind reported in the last 24h
```

`status --json` carries the same data under `policy_freshness`, `identity_service`, `authority` and `evidence`. The
dashboard URL is printed **without** the administrator token.

## 5. Who approved it? Approval provenance

Zero Standing Privileges means a mutating action needs a grant. How the grant came to exist is recorded, because
"who let that happen" must have an answer:

| Source (as the review prints it) | Meaning | Where the actor and time come from |
|---|---|---|
| `policy` | Policy allowed it with no approval needed (for example plain read-only inspection) | the allow decision itself |
| `manual_human` | A person ran `bapedge zsp approve <req-id>` and typed the one-time code | ledger event `approval_approved by=<name> method=human_interactive_oob req=<id>`, timestamped |
| `auto_approve_window` | Inside a window a person opened with `bapedge zsp autoapprove on --duration ...` | ledger event `auto_approve_on by=<name> duration=... until=...`, and `auto_approve_off` |
| `remembered_rule` | A rule a person chose to remember | the rule id on the grant |
| `session_pattern` | A person approved a pattern for this one session (`bapedge zsp approve <id> --session`, for example `go test in bap-edge`); later matching commands in that session run without asking | the audit row's `approval_detail`: `session-pattern rule=<id> scope="..." approved_by=<name> created=... expires=... request=<req-id>`; the rule is signed, bound to one session, workspace and shell, and lasts 4 h by default (12 h maximum) |

`by=` is the first username BAP can find: `SUDO_USER`, `USER`, `USERNAME`, `LOGNAME`, then the operating-system
account, then the last element of the home directory, otherwise the literal `user-unknown`. Environment variables can be
set by any process, so the enrolled email is recorded in its own field on the same row; read `by=` as "who the machine
believed was typing" and the email as the stronger evidence.

An agent can never approve its own request or open an auto-approve window. `no_auto_approve` effects (publishing,
destructive, administrative, network egress) are never covered by a window.

## 6. Everything that flowed through BAP: logs and transactions

If you cannot see what went through BAP, you are trusting it blindly. Where to look:

| You want | Command | What you get |
|---|---|---|
| Is BAP healthy right now? | `bapedge status` | The sections above |
| What happened in this session? | `bapedge history <session-id>` | Timeline: attempted, what policy wanted, what BAP did, who approved |
| What happened across everything, and what did BAP miss? | `bapedge history --review --since 24h` (`--json` for tools) | Totals, refusals by cause, allowed-by-authorisation table, approval and window events (who/when), suspected misses |
| Has the ledger been altered? | `bapedge verify-log` | Hash-chain check of the audit ledger |
| One decision, in full | the `receipt` printed by `bapedge exec` | See below |
| Fleet view | control-plane dashboard `/dashboard/v3/` | Sessions, defense layers per session, approvals |

`--review` reads **every** audit ledger it can find (state directory, workspace `.bapstate`, home `.bapstate`, recovery
copies), removes repeated events, and keeps test sessions (`sess-cchook-*`, `diagnostic-*`) out of the totals.

### What a receipt tells you (real, shortened)

An allowed read-only command:

```json
"allowed": true, "decision": "allow", "canonical_action": "git:inspect:read",
"defense_observations": [
  { "layer": 3, "producer": "edge/content-pinning", "decision": "passed" },
  { "layer": 3, "producer": "edge/content-pinning", "decision": "passed" },
  { "layer": 2, "producer": "edge/execution-broker", "decision": "ALLOWED_EXECUTED" }
],
"identity": "spiffe://bap.internal/workstation/wkstn-<id>/principal/agent-claude-code-<id>",
"delegation": "user:<user>->agent:claude-code",
"sandbox_profile": "windows-restricted-token",
"grant_id": "grant-...", "caller_binary": "...\\Git\\usr\\bin\\sh.exe"
```

Read it as: two pins verified (C3), the broker decided and ran it (C2), under a restricted token, as this agent acting
for this user, using this grant.

A command held for a human:

```json
"decision": "pending_approval",
"reason": "ZeroStandingPrivilegeViolation: HumanApprovalRequired: dev:go:vet,fs:file:read,dev:go:test has no usable permit ...",
"suggestion": "HUMAN APPROVAL REQUIRED [req-...]: run 'bapedge zsp approve req-...' in your terminal.",
"sandbox_profile": "not-executed"
```

`not-executed` is the part to check: nothing ran.

A refusal caused by an expired policy, not by a violation:

```json
"allowed": false, "decision": "deny",
"reason": "FATAL: signed policy offline budget expired; reconnect to the enrolled control plane and sync ...",
"suggestion": "Command executable is not in the approved developer whitelist. ..."
```

The `suggestion` there is wrong for the `reason`. The review classifies refusals by cause precisely so this kind of
mislabel is visible (section 7).

## 7. Learning from what BAP missed or got wrong

`history --review` is a list of suspicions with the evidence behind them, never a verdict. Findings it raises today:

| Finding | What it suggests |
|---|---|
| `hook_silent` | An agent was seen by the broker but no hook evidence arrived: native edits and reads may be unrecorded |
| `refusal_loop` | Ten or more refusals and no allowed action: the agent is stuck, or the reason is mislabeled |
| `policy_expired` | Refusals caused by an expired policy; operational, with the remedy `bapedge login` then `bapedge sync` |
| `auto_approve_unrecorded` | Actions were auto-approved but no window was ever recorded, so nobody can be named |
| `fixture_in_ledger` | Test sessions share the ledger with real ones |
| `ledger_fragmented` | Evidence is split across ledger files |
| `no_prompts` | Actions with no recorded prompt: their cause cannot be reviewed |

And it always ends with what it cannot see: a quiet ledger is not proof that nothing happened, a silent layer may be an
unsupported client rather than a disabled one, and "allowed" does not mean the action was right.

### Mistakes BAP made in the session that produced this document

Kept here on purpose; each has a ticket in [the Jira drafts](jira/2026-12-17-status-layers-audit-tickets.md).

1. `bapedge status` printed the administrator token. (Fixed.)
2. The policy was stale for a long time before anything said so. (Fixed: Policy Freshness.)
3. An expired-policy refusal carried the wrong remedy text. (Open.)
4. Turning auto-approve on or off left no ledger event. (Fixed in the working tree; needs the new build installed.)
5. `gofmt`, a Go toolchain command, was treated as an unknown binary needing a human. (Fixed, narrowly.)
6. With an auto-approve window open, plain `go vet`/`go test` still waited for a human. (Likely fixed: `go -C <dir> test` was classified as an unknown action, which a window does not cover; it now takes the class of its subcommand. Needs a check on a real window.)
7. Three different SPIFFE ID shapes appear across receipts and the identity service. (Open.)
8. The ledger was spread over ten files and mixed test with real sessions. (Review reads all; root cause open.)
9. The first command in a cold session spent about nine seconds before running. (Open.)

### Is every workstation's record in the console? Two-way sync

Not seeing something is not the same as it not happening, so the console checks that the record is complete.

- **The workstation announces.** The daemon, within seconds of starting or reconnecting and then every 30 seconds,
  tells the control plane what it holds and has not uploaded: how many events, the oldest, the ledger tail hash, and
  how many the control plane refused (HTTP 403).
- **The control plane can demand.** It answers each check-in with "none" or "sweep". It demands a sweep when you press
  **Request sync** (one workstation or all), or when a connected workstation holds unsent events and nothing has
  arrived from it for 5 minutes (at most once per 2 minutes).
- **The workstation reports back.** It uploads what it holds and says how many it sent and how many remain, and the
  console shows it: when, how many, and whether you asked or the control plane noticed.

A sweep only asks a workstation to upload records it already holds. It cannot run anything or read anything outside the
audit ledger. A stopped daemon cannot hear a demand; it answers when it next connects. The console shows a workstation
that has stopped checking in as **Not checking in**. The sync state is stored in the control plane's database, so a
pending request and the last report survive a restart or redeploy; the last-event time refills at the next check-in.

### C5: does the control plane accept this binary?

C5 is the control plane's own check of the workstation's binary. It used to run only at enrollment and when an agent
asked for a grant through the identity service, so everyday work never triggered it and `status` showed NOT_OBSERVED.
Now the daemon states the hash of its own executable at every check-in. The control plane judges it against what the
agent was enrolled with (production profiles allow only listed hashes), answers **passed**, **rejected** with a reason,
or **unknown**, and records its own evidence (an unchanged verdict at most once an hour). `status` shows the answer and
how old it is. The workstation only displays the verdict: it cannot upload layer-5 evidence, so it cannot vouch for
itself. A build that differs from the enrolled binary, such as a development build, is reported as rejected.

### What each event tells the console about who ran it

Besides the decision, each event now carries the evidence a reviewer needs to ask "what did BAP miss": the calling
program and its hash, the process chain, the parent and process IDs, the agent lineage and root agent, the linked
sessions, the time policy and pre-execution took, the destination tenant, and any error. The workstation reports these
about itself, so they are evidence, not proof: the control plane stores them outside the tamper-evident hash chain and
bounds their sizes. A test on the workstation fails if a new ledger field is neither uploaded nor listed as
deliberately kept local, so a field cannot be recorded locally and never reach the console without someone deciding that.

### Identity: one ID shape, standard tokens, and where the keys live

**One shape for an agent.** An agent principal is `spiffe://TD/workstation/W/principal/P`: beneath the workstation it
runs on. The control plane's session and principal records and the session start on the workstation all build it the
same way (`spiffeid.ForPrincipal`), so a grant, a session and a control plane record agree on who the agent is. Records
written before the merge hold the short form `spiffe://TD/principal/P`; `spiffeid.SamePrincipal` still matches them.

**Standard identity tokens (JWT-SVIDs).** An enrolled workstation can ask the control plane for a 5 minute token that
says "I am this workstation", for one named audience: `POST /api/v1/svid/jwt` with `{"audience":["https://..."]}` and
optionally `"alg"`. The subject is always the caller's own workstation; it cannot be chosen. A service verifies the
token against the keys at `/.well-known/spiffe-bundle.json`, which are separate from the grant keys, so a grant key can
never verify an SVID or the other way round.

| `alg` | Use it for |
|---|---|
| `ES256` (default) | Anything that uses a standard SPIFFE library. The SPIFFE JWT-SVID standard allows only RSA and ECDSA. |
| `EdDSA` (Ed25519) | Verifiers of ours, which already use Ed25519. |
| `ML-DSA-65` | Verifiers of ours that need post-quantum signatures. |

The caller picks the algorithm and gets exactly that one; there is no fallback to another. The performance test checks
all three against the published build.

**Where a key lives.**

| Key | Where | Why |
|---|---|---|
| Workstation proof key (binds every grant to the machine) | First that works: Windows Credential Manager, macOS Keychain, Linux Secret Service; then an environment variable (`BAP_SECRET_BAP_EDGE_PROOF_KEY`); then `proof_key.json` | A file can be copied by anything running as the user; a credential store ties the key to the login. |
| Control plane signing keys (grants, workstation credentials, SVIDs) | Derived from the control plane's stable secret today | Simple, no key files, but whoever reads the secret holds every key. |

`status` reports where the proof key is. The file copy stays by default because an older `bapedge` on the same machine
reads only the file. Once none does, set `BAP_PROOFKEY_FILE=off`: new keys are then kept only in the store, and an
existing file is removed, but only after the store holds the same key.

The credential store is used only by the workstation's real installation, the one that has no `BAP_STATE_DIR`. Any run
with an explicit `BAP_STATE_DIR` (every test and CI run sets one), any state directory inside the temp folder, and every
`go test` keeps its key in its own state directory and never touches the credential store, so a test can neither read
nor overwrite the key of the real workstation. A real installation that sets its own `BAP_STATE_DIR` opts in with
`BAP_PROOFKEY_STORE=os`. Each state directory has its own entry in the store, named from a hash of its path.

**Recommendation for the deployed control plane: AWS KMS.** Keep the grant, workstation and SVID signing keys in KMS
instead of deriving them from one secret. The private key never leaves KMS, every signing call is logged in CloudTrail,
who may sign is an IAM policy, and rotation is a new key with a new `kid` published beside the old one until its tokens
expire. ES256 maps directly to a KMS `ECC_NIST_P256` key. Before relying on KMS for Ed25519 and ML-DSA-65, check which
key specs your region offers at deploy time; until both are available there, those two stay derived from the secret.
The code change is small because signing already goes through a `crypto.Signer`: a KMS-backed signer, plus converting
KMS's DER ECDSA signature to the raw form a JWS needs. This is not built yet. Workstation keys stay in the credential
store above: KMS is for the service, not for laptops.

### Design rule: assume any layer can be absent

No layer is trusted to be present. The 2026-12-17 review showed Layer 1 (hooks) silently off for a whole day
because a hook command pointed at a file that did not exist (see `docs/BAP_TRANSACTION_SHOWCASE_2026-12-17.md`).
So every layer must satisfy three things:

1. **Detect its own absence.** `status` and `history --review` say when a layer or control has no evidence, and
   check the cause where it can be proved (for hooks: that every registered hook command exists).
2. **Be covered by the layers beneath it.** A missing hook is missing coverage, never a permission. The broker (L4)
   evaluates every command it receives whether or not a hook ran, and pinning (C3) and the ledger do not depend on hooks.
3. **Work with either build.** The enforcing `bapedge` on a machine may be older than the one reporting on it. New
   reports must read what older builds wrote, and a new build must not be required for enforcement to hold.

Known uncovered path: native file reads and edits by the agent are visible only to Layer 1. With hooks silent,
nothing below sees them. Closing that is NEW-27.

#### How a Claude Code or Codex session is protected, exactly

- **Hook & plugin provisioning (`bap install` / `bap setup`):** `bap-edge` provisions native plugin directories (`plugins/claude/` with `hooks/hooks.json` calling `bap-hook-adapter` on `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`, `SessionEnd`; `plugins/codex/` with `hooks.json` and `scripts/bap-hook-adapter`), so you do not edit hook JSON by hand.
- **Deterministic Claude overlay (`bap claude` / `RunClaude`):** Passes `--settings` and `--setting-sources` as a process-only overlay and rejects conflicting bypass flags (`--dangerously-skip-permissions`, `--bare`, `--disable-hooks`, etc.).
- **L3 PATH shims (`bap claude` / `bap codex` launchers):** Prepend the session shim directory to `PATH` so bare shell commands route through `bapedge exec`.
- **L4 broker & restricted token (`bapedge exec`):** Covers commands sent through `bapedge exec` / `bapsh` (with Cedar policy C2, content pinning C3, risk scoring C4, and ZSP). Native in-client `Edit`/`Write`/`Read` tools have no OS boundary unless the client itself is launched inside `bapedge agent` (`bap claude --sandbox` / `bap codex --sandbox`: Windows AppContainer, macOS Seatbelt, or Linux `bwrap`).

#### What protects an agent that has no hooks

| Layer / Control | Present without hooks? | What it catches | Blind spot when hooks are absent |
|---|---|---|---|
| **L1 Hooks / Plugins** | **No** | — | Native client `Read`/`Edit`/`Write`/`Bash` never fire C1 hook blocks. |
| **L2 BAP MCP (`bapmcp.exe`)** | **Yes** (if configured) | `bap_read_file`, `bap_write_file`, `bap_edit_file`, `bap_list_dir`, workspace-inspection `bap_execute`, `bap_request_task_grant` | Model may choose built-in tools or third-party MCP servers instead unless locked down. |
| **L3 PATH Shims** | **Yes** (via launcher) | Unqualified shell binaries resolved via `PATH` | Absolute binary paths or built-in non-shell tools. |
| **L4 Broker (`bapedge exec`)** | **Yes** | Every command sent through `bapedge exec` / `bapsh` (C2, C3, C4, ZSP) | Commands/edits that never invoke `bapedge exec`. |
| **L5 Gateway (`bap-gateway`)** | **Yes** | All external API / DB calls behind the gateway (DPoP, RFC 9421, Status List, `bap_use`) | Direct internet calls unless blocked by OS sandbox egress. |
| **OS Sandbox (`bapedge agent`)** | **Yes** (with `--sandbox`) | Filesystem outside workspace, `.ssh`/`.aws`, raw internet egress | In-workspace files unless combined with `--bapsh` / `--confine` (Linux). |

Design note for closing the remaining gaps: [DESIGN_HOOKLESS_AGENT_PROTECTION.md](DESIGN_HOOKLESS_AGENT_PROTECTION.md).

## 8. Developer overrides versus autonomous agents

| Capability | Autonomous AI agent | Human developer |
|---|---|---|
| Request a grant through the broker | Yes (evaluated by the PEP) | Yes |
| Run a governed command | Yes, with a usable grant | Yes |
| Approve a pending request (`bapedge zsp approve`) | **No** | Yes (one-time code in an interactive terminal) |
| Open an auto-approve window | **No** | Yes (interactive challenge) |
| Developer override (`bapedge dev-override on`) | **Strictly forbidden** | Yes (interactive terminal and code) |
| Re-pin assets (`bapedge pin scan`) | No | Yes |
| Emergency session revocation | No | Yes |

## 9. Verify your own install

```text
bapedge status                       # sections in section 4; nothing should claim more than it observed
bapedge pin list                     # pinned assets match disk
bapedge history --review --since 24h
bapedge verify-log
```

The full acceptance runbook, including leaving hooks unapproved on purpose to prove L2-L4 report independently, is
[FRESH_INSTALL_ACCEPTANCE.md](FRESH_INSTALL_ACCEPTANCE.md).
