# Handoff: a person runs the risky commands

Status: awaiting approval (2026-12-25). Story 1 in [JIRAStories.md](../../../JIRAStories.md).

## Why

Today an agent tries a command, is refused, asks for approval, waits and retries. That costs time, and the
agent ends up running the risky command itself. The person should own running anything risky. With handoff the agent knows up front, does its reads and
edits, and hands the risky commands to a person to run.

**Goals:** no try-and-fail; commits and pushes are run by a person; one handover per batch.
**Not goals:** proof of what the person ran; handing over file edits; changing what is permanently denied.

## Approaches

| | Trade-off |
|---|---|
| **A. Plain commands (chosen)** | Small and quick. BAP has no record of what actually ran. |
| B. A human-only BAP command runs them and saves the result | Full record, but saved output can hold secrets and needs redaction and limits. |
| C. A now, B later | B can be added without changing A. |

The developer chose A.

## Behaviour

**Setting.** `bapedge config set approval handoff` (**default**) or `ask` (today's behaviour). The default applies to new and
upgraded installs. Where no person is present, such as CI, a handover ends the step, as a pending approval does
today; set `ask` there only if someone can approve. Workstation-level
only, like the enforcement mode: never read from a repository file or an environment variable. Managed
configuration can lock it. Only a person can change it, in either direction (`refuseAgentContext`).
Enforcement stays `enforce`; in `audit` mode handoff only records what it would have handed over.

**What is handed over.** Shell commands with any action that needs approval today, plus
`git:commit:write`. The default policy *allows* commits, so this addition is required. That action covers
`git add`, `git commit` and `git stash`, so all three are handed over.

**What stays the same.** Reads, workspace edits, builds and tests that policy allows. Commands already
covered by a session or remembered approval. Permanent denials (credentials, policy files, self-approval,
`dev-override`) stay denials and are never handed over. Native tool actions, such as file edits, cannot be
run by a person, so they follow `ask`.

**The check comes first.** It runs before any grant is issued or spent, in one function called from every
shell decision point (`cmd/exec.go`, `cmd/plugin.go`, `internal/bapsh`). No pending request is created.

**What the agent is told.** At session start, and again as the refusal text if it tries anyway. The list of
kinds is built from the loaded policy, so it cannot drift. Both copies of the session text are covered
(`cmd/plugin.go`, `cchook/interceptor.go`).

> Handoff is on. A person runs: git add, commit, stash and push; deletions; interpreters and unknown
> programs; installs; network calls. Do not try these. When your reads and edits are done, give one numbered
> list of exact commands in the person's shell, what each affects and what result to expect. Then check the
> result with reads or the output they paste.

**Records.** Each handover is written to the ledger as `handed_off`, with the command. History review counts
it separately from refusals and does not report it as a refusal loop.

## Limits

- It covers only what goes through BAP's hooks and broker.
- The agent writes the commands and a person runs them with full rights. A person who does not read them
  gains nothing; a script the agent edited is as risky as the command.
- Interpreter runs are handed over every time, which can slow agents that script their own work. A session
  or remembered approval avoids this.
- The agent can only confirm results through reads. `gh` calls may themselves be handed over.

## Tests

Go tests in `bap-edge`: commit, push, delete and interpreter commands are handed over and create no pending
request; reads and allowed builds run; denials stay denials; existing approvals still run; `ask` behaves as
today; handoff is the default with no setting; the setting is refused in an agent session and ignored from a repository file; the session text names
commit and push.

## Outside this design

- Quieter prompts (story 2) are separate fixes and can share the plan.
- Instruction files are protected; a person updates them. Wording for `CLAUDE.md` is in
  [handoff-claude-md.md](handoff-claude-md.md). The templates that generate instruction files change with
  the build.
