# Approval Coach

BAP learns from your own approvals. When you approve a command you can tell BAP to remember it, and
it then permits that command without asking again for a limited time. There is no model or LLM
anywhere in this: a rule exists only because a person typed a one-time code, and matching it is exact.

## Use

```powershell
bapedge zsp approvals                              # what is waiting
bapedge zsp approve req-1234abcd                   # this once, as before
bapedge zsp approve req-1234abcd --remember        # and remember it for 7 days
bapedge zsp approve req-1234abcd --remember --days 1
bapedge zsp coach                                  # remembered commands and suggestions
bapedge zsp coach forget rule-1234abcd             # or: forget --all
```

When you approve, BAP shows how often you have approved and denied that exact command. From the third
approval it suggests `--remember`; `zsp coach` lists the same suggestions.

## Try it

Use one PowerShell window opened from the Start menu, not a terminal inside an agent app or agent IDE
(Claude, Cursor): BAP records those as agents and refuses `approve` and `deny` there. You type both the
agent's commands and your own. Do not pipe or redirect the `exec` commands: captured output looks like
an agent and records the window.

Build first with `.\scripts\build_binaries.ps1`, then set `$bap` to the built binary (from the
repository root: `$bap = "$PWD\bapedge.exe"`) and run:

```powershell
mkdir $env:TEMP\coachdemo
cd $env:TEMP\coachdemo
git init
Set-Content check.py "print('coach ok')"
```

1. `& $bap exec --source claude-code --session-id coach-1 --shell bash "python check.py"`.
   It is refused with a `req-…` ID.
2. `& $bap zsp approve req-… --remember` with that ID, then type the code.
3. Step 1 with `coach-2`. It prints `coach ok` with no request. `& $bap zsp coach` lists the rule.
4. `Set-Content check.py "print('changed')"`, then run with `coach-3`. It is refused again.
5. `& $bap zsp deny req-…`. BAP says it forgot the rule.
6. `& $bap exec --source claude-code --session-id coach-4 --shell bash "git push origin main"`, then
   `& $bap zsp approve req-… --remember`: it refuses to remember a push. Deny the request.

## What a rule covers

| Bound to | If it differs |
|---|---|
| The exact command text | You are asked |
| The workspace folder | You are asked |
| The declared shell (`bash`, `pwsh`, `cmd`, `bapsh`) | You are asked |
| The SHA-256 of each file named on the command line | You are asked |
| The effects (actions and resources) you approved | You are asked |

A rule also stops matching while the workspace holds a file that could run in place of the program
(for example `python.cmd` next to a rule for `python …`).

Rules last 7 days by default and 30 at most. They are signed, live in BAP's protected state, and each
use mints a single-use, command-bound permit that is recorded in the audit log
(`ZSP_REMEMBERED_RULE_GRANT`) and shown in `zsp playback` as `REMEMBERED rule-…`.

## What can never be remembered

- Publishing (`git push`), deletion, administration and network access.
- Anything policy denies, and policy or privilege changes.
- Targets outside the workspace.
- Commands with pipes, chains, redirects, variables or substitutions.
- Native tool calls (file Read/Write/Edit). Only shell commands.

A signed policy change that denies the effect, or marks it always-ask, overrides existing rules.

## Know before you remember

**BAP pins the files named on the command line, not the code they load.** An agent that may edit the
workspace can change an imported module, a test file or a build script, and a remembered
`python check.py` or `go test ./...` will run it without asking. Treat remembering an interpreter,
test or build command as trusting the agent with code execution in that folder until the rule
expires. Use a short `--days`, and remember only what you would let the agent run unattended.

Other limits:

- A plain approval (without `--remember`) still grants by action, as before, not by command text.
- Denying a request for a remembered command removes its rule. A deny is only possible when BAP asks,
  so to stop a working rule use `zsp coach forget`.
- A very long agent session can reach the per-session permit limit; BAP then asks again.
- Rules are per machine. They are not shared with the control plane or other developers. For
  fleet-wide changes use `bapcontrolplane policy suggest`.

## If an LLM is ever used

Not today. The rule for any later addition: an LLM may help a person write or review something, and
the only thing BAP may take from it is a finite, checkable input that a person submits through the same
human approval. Its output never authorizes anything, and BAP never learns from agent or model text.

## Related

`bap learn` (network hosts), `bap recommend` (ask an administrator), `bapcontrolplane policy suggest`
(fleet) and `zsp autoapprove` (time window) are separate mechanisms; see
[PERMISSION_POLICY.md](PERMISSION_POLICY.md).

## Code and tests

[approval_coach.go](../bap-edge/internal/authz/approval_coach.go),
[zsp_coach.go](../bap-edge/cmd/zsp_coach.go);
[authz tests](../bap-edge/internal/authz/approval_coach_test.go) and the
[end-to-end test through the agent hook](../bap-edge/cmd/zsp_coach_e2e_test.go). The tests stand in for
the terminal one-time code, so the interactive prompt with `--remember` is checked by hand.
