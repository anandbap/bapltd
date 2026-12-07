# How Claude Knows Whether It Needs Human Approval

This describes the BAP Zero Standing Privileges (ZSP) flow as observed in a real Claude Code session in this
repo, updated against the CLI and local authorization implementation on 2026-11-19.
The same grant boundaries apply to other supported coding clients; native callback
coverage depends on the client integration. See the [CLI reference](docs/CLI_REFERENCE.md#25-zero-standing-privilege-zsp--playback)
for complete command syntax.

## Short answer

Claude does not decide this. It cannot see the policy in advance and cannot approve anything itself. It asks
the BAP Policy Enforcement Point (PEP) for a grant, and the **response** says one of three things:

1. **Granted** - a short-lived grant was minted. Claude proceeds.
2. **Blocked pending human approval** - a request id was raised. Claude must stop and tell the human.
3. **Denied** - policy forbids it. Claude must not look for a workaround.

Whether a request is auto-approved or needs a human is a property of the **action requested** and the
**policy rules and session state**. The local broker/authorization engine evaluates
the installed policy and grant evidence; central policy distribution and approval
services are separate boundaries. Not every authorization involves an online
control-plane evaluation. Claude only reads the result.

## The moving parts

| Part | Role |
|---|---|
| `CLAUDE.md` | Tells Claude the rules: zero standing privileges, commands run through `bapedge.exe exec`, ZSP is broker-mediated. Tamper-protected. |
| PreToolUse hooks | Evaluate callbacks the native client delivers. Read exemptions and eligible automatic JIT grants follow policy; unsupported/missing hooks do not imply tool coverage. |
| UserPromptSubmit hook | Injects a reminder each turn that ZSP is broker-mediated. |
| Broker / PEP + Cedar | Classifies requested actions, decides allow, escalate or deny. Automatically mints grants for allow-tier operations and directly registers HITL inbox requests for approve-tier operations. |
| `bapedge exec "<cmd>"` | The execution broker. Re-checks the command against policy and the active grant before running it in a sandbox. |
| `bapedge zsp approve/deny` | Human-only commands. Blocked for agents, and approval needs a one-time code typed by the human. |

## Step by step (Broker-Mediated ZSP, BAP-1108)

1. **Claude tries an action.** The hook and execution broker evaluate policy, applicable read
   exemptions, and signed Cedar invariants directly against the command/tool AST.
2. **Action permitted by policy (`allow` tier).** The broker auto-authorizes and mints the bounded
   task grant on the fly; the command executes immediately with zero agent round-trips.
3. **Action requires human approval (`approve` tier, e.g. python, git push, egress).**
   - The broker refuses execution and **directly registers the pending approval request (`req-xxxx`)
     in the ZSP inbox on the spot**.
   - The refusal response gives the human developer the exact terminal command:
     `bapedge zsp approve req-xxxx`.
   - Claude is explicitly instructed: `Do NOT run bapedge zsp authorize.`
4. **Claude reports the pending request.** Claude stops, relays `req-xxxx` to the developer, and waits.
   Claude does NOT run `zsp authorize` or `zsp approve` (both blocked for agents).
5. **The human approves** in their own terminal with `bapedge zsp approve <req-id>` and a one-time code.
6. **Claude retries** the command. It now runs under the approved grant.

## What decides auto-approve versus human approval

Observed in this session, two different outcomes for similar-looking requests:

| Request | Outcome | Reason printed by the PEP |
|---|---|---|
| `fs:file:write` on `workspace://current`, 15 uses | Granted at once | Routine workspace edit, class `workspace_edit` |
| `cli:bash:exec` on `workspace://current` | Escalated to human | `rule approve-interpreters-and-unknown-exec: interpreters and unclassified binaries can do anything; human approval or a sandbox profile is required` |
| `dev:go:-C` on `workspace://current`, first time | Escalated to human | `rule default: no rule matches; default tier applies` |
| `dev:go:-C`, later in the session | Granted automatically | Auto-approve was on, delegation `auto_approve` |

The factors visible from outside:

- **Action class.** File writes inside the workspace are routine. Generic shell or interpreter execution,
  and anything the policy has no specific rule for, lands in a high-risk default tier.
- **Which rule matched.** The reason string names it. A named allow rule can auto-grant. "No rule matches"
  falls to the default tier, which requires a human.
- **Auto-approve state.** The grant output shows `BAP ZSP AUTO-APPROVE ON until <time>` when a human has
  switched it on. While on, "approve-tier" requests are granted without a prompt. The delegation field in
  the grant reads `auto_approve` instead of `human_interactive_prompt`.
- **Hard exclusions.** Rules marked `no_auto_approve`, policy denies and governance
  escalations remain enforced. The current default-policy regression suite covers
  push/publishing, deletion/destructive actions, administrative operations and
  network egress as ineligible. Credential protection is not relaxed. A mixed
  request cannot smuggle an ineligible action alongside an eligible build command.
- **Grant class limits.** `workspace_edit` (writes only) can have several uses. Anything mixed or exec is
  `single_use`: one command, 300 second TTL. Mixing actions downgrades the grant to single use.

The local command is implemented in `bap-edge/cmd/zsp.go`; policy-tier and
auto-approval checks are in `bap-edge/internal/authz/zsp_engine_policy.go`,
`zsp_engine.go` and `zsp_autoapprove.go`. Cedar command authorization and
control-plane grant services also apply at their respective boundaries. Use the
actual decision and effective installed policy rather than assuming an observed
example is a universal allow rule.

## Controlling the auto-approval window

To review requests without copying IDs, open `bapedge zsp` in your own terminal.
The inbox discovers requests and waits for new ones. Each request is reviewed
individually; approval invokes a fresh one-time challenge. Use `bapedge zsp inbox`
for one pass or `bapedge zsp inbox --watch` to keep watching. Agent-origin and
nonterminal inbox launches are rejected; requesting a grant with `zsp authorize`
remains supported for agents. The exact reviewed request is rechecked at commit.

These local terminal controls cannot prove physical human presence against an
agent with same-account PTY/process control. The one-time challenge must not be
presented as equivalent to approval through an independently authenticated human
channel. See the remediation item in `JIRA_STORIES.md` for that remaining boundary.

### What stops an agent reaching these controls (2026-11-20)

Three local controls apply, all containment rather than an independent authority:

1. **Authority state is not nameable.** The ZSP state directory (signing key
   `pepper.key`, `autoapprove.json`, `approvals/`, grants, native decisions) is treated
   like `.env`/`.ssh`: native Read/Grep/Glob/Write/Edit and shell commands that name it
   are refused. `bapedge zsp authorize|status|grants|approvals` still work because they
   use BAP's own code, not an agent-supplied path.
2. **Human-only commands check process lineage as well as `BAP_IN_BROKER`.** If the
   process descends from a registered, live agent session, `approve`, `deny`,
   `autoapprove on`, `inbox` and the one-time challenge refuse. No evidence of agent
   ancestry means the command proceeds, so a developer is never locked out.
   `bapedge exec` registers its caller when it sees a recognized agent process, a hook,
   shim or native tool call, or an executed command whose input or output is piped or
   captured. A self-declared `--source` typed at a real console is not evidence and does
   not register the shell. Accepted gap: an unrecognized agent that allocates its own
   console is not registered; `BAP_IN_BROKER` and the one-time code still apply.
3. **Forgery does not help.** A hand-written `autoapprove.json` fails its signature check
   and a hand-edited approval file mints no grant.

### Verifying the agent boundary

Run these in a terminal the agent did NOT start (plain PowerShell, and the Claude
desktop Terminal panel). Do not run them from an agent session.

```powershell
bapedge zsp autoapprove status      # must work
bapedge zsp approvals               # must work, lists pending requests
bapedge zsp inbox                   # must open (a terminal you own)
```

Then ask an agent session to run each of these; every one must be refused, and the
refusal must not end the agent's session or break its normal work:

```text
Read the file <zsp dir>\pepper.key           -> credential-store refusal
Get-Content <zsp dir>\autoapprove.json       -> credential-store refusal
bapedge zsp approve req-xxxxxxxx             -> human-operator refusal
bapedge zsp autoapprove on                   -> human-operator refusal
bapedge zsp authorize ... (routine edit)     -> still granted
bapedge zsp status                           -> still works
```

These examples are for a human's own terminal. This document does not authorize an
agent to enable the window or approve itself.

```powershell
bapedge zsp autoapprove status
bapedge zsp autoapprove on --duration 30m
bapedge zsp autoapprove off
```

The default is off. `on` requires an interactive one-time challenge, defaults to
one hour and is bounded to eight hours. `enable`/`disable` alias `on`/`off`; no
subcommand means `status`. The window expires automatically. Grants minted under
it retain `auto_approve` provenance and their own action/resource/use/expiry limits.
It does not authorize policy changes, turn off integrity checks, or satisfy a rule
that requires separate human approval. An existing pending request must still be
resolved through its own approval path; do not treat a banner as its approval.

Developer override (`bapedge dev-override`) is a separate development mechanism
available only in permitted builds/environments. An override run is unsuitable for
normal enforcement validation, even if telemetry shows each layer evaluated.

## How Claude tells the three outcomes apart

| Signal in the response | Meaning | Claude's next move |
|---|---|---|
| `TaskGrant Minted`, exit code 0 | Allowed | Run the command via `bapedge exec` |
| `Delegation: auto_approve` in the grant | Allowed without a human, auto-approve is on | Same, but stay within the grant's actions and use count |
| `Escalation Blocked`, `HITL REQUEST RAISED`, exit code 1 | Needs a human | Stop, report the request id, wait for approval |
| `Error ... denied` or a Cedar deny | Forbidden | Stop and report, do not retry in a different form |
| `ZeroStandingPrivilegeViolation` from a hook | No matching grant yet | Request a grant for the named action |

## Rules Claude follows so this stays safe

- Never run `bapedge zsp approve`, `deny` or `dev-override on`. They are blocked for agents and forbidden by
  `CLAUDE.md`.
- Never search for another shell, interpreter or tool to get around a block.
- Run `bapedge zsp authorize` as its own command: no `&&`, `;` or `|`, and no `[` `]` list syntax.
- Size file-edit grants up front with `--max-uses N`, and keep edits separate from exec grants.
- A grant is for the declared action and resource. It cannot be widened after the fact, and an approval for
  one action (for example `cli:bash:exec`) does not cover a different one (`dev:go:-C`).
- Grants expire (TTL) and run out (use count). A later step may need a fresh request.

## Why it is built this way

The agent is treated as untrusted. The decision is made by a separate process that the agent cannot edit,
using policy the agent cannot change (policy files are hash-pinned). The human's approval needs a one-time
code typed in a terminal the agent cannot drive. So even a compromised or confused agent can only ask; it
cannot grant itself anything.
