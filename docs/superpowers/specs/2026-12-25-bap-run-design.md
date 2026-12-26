# `bap run <agent>`: one native launcher

Status: approved; "Registration and restricted runs" awaits approval.

## Intent

A person starts every governed agent with `bap run <agent>`. The agent gets an identity and working
hooks, or it does not start. No `.ps1`, `.bat` or `.sh` launcher is involved.

Why: the script launchers failed in three ways in one session (a `git`/`powershell` stand-in that
started a second bapedge, a hook named by a file not on PATH, a hidden Git Bash), give no identity,
and rewrite files in the project.

## Commands

| Command | Meaning |
|---|---|
| `bap run claude [args]` | Governed launch. Args after the agent name go to the agent. |
| `bap run codex [args]` | Same. Also `copilot`, `opencode`, `antigravity` (or `agy`). |
| `bap run [--provider P] -- <command>` | Unchanged: run a command in the sandbox. |
| `bap claude`, `bap codex`, `bap agy`, `bap client <agent>`, other direct forms | Removed. |

`bap run claude` changes meaning: today it sandboxes `claude`; that stays as `bap run -- claude`.

## Launch sequence (every agent)

1. Require an enrolled workstation.
2. Verify the agent's hooks can load (table below). If not, stop and say why.
3. Start the session.
4. Start the agent held, register its identity, then release it. **No identity, no start.** This
   replaces today's "NO IDENTITY, running without one". The control plane and identity service must
   be reachable to start an agent.
5. Child environment: session, server and source variables, and bapedge's folder appended to the end
   of PATH.
6. On exit, end the session.

## Agents

| Agent | Today | Needed before `bap run` accepts it |
|---|---|---|
| claude | native (`bap claude`), process-scoped hooks, identity | move to `bap run`, fail closed, prove handoff live |
| codex | native, managed install, identity; live proof of managed loading pending | hooks verified from `plugins/codex` or `managed install` |
| copilot | script; writes session and MCP files, no hooks file | hooks verified from `plugins/copilot` or `managed install` |
| opencode | script; MCP and rules file only | `plugins/opencode` verified to block |
| antigravity | script; MCP and rules file only | `plugins/antigravity` verified to block |

"Verified" means a live run where a handed-over command is refused by the hook. An agent that has not
passed is refused by `bap run`, never started ungoverned.

## What the scripts did

| Behaviour | Decision |
|---|---|
| PATH stand-ins for git, python, curl, powershell, cat, rm | Dropped. Hooks cover these commands. |
| Package mirrors (Maven, npm, pip) | Moved to Go, only when `BAP_NEXUS_URL` or config names a mirror. The scripts' made-up default host is dropped. |
| Writing `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, settings; backup and restore; watchdog | Dropped. Guidance goes through the session-start hook. No project files are rewritten. |
| Git Bash path | Not needed without the git stand-in. |
| Control plane auto-start | Dropped. |
| Looking for launcher scripts in the current folder | Removed. A project could plant one. |

## Removal

Last, once no agent depends on them: `run_*_bap.{ps1,bat,sh}`, `scripts/bap_launcher_engine.ps1`,
`bap/launchers/`, and their references in doctor, the Python CLI, CI, install, build and release
scripts, tests and docs. `review_session` scripts stay.

## Stages

1. `bap run claude`, fail closed, direct forms removed. Live check.
2. codex, then copilot, each with a live check.
3. opencode, antigravity, each with a live check.
4. Delete the scripts and their references.
5. Later, separate design: IDE modes, Gemini, Cursor. Their scripts stay until then, so stage 4
   keeps what they need.

## Not doing

Sandboxing approved agents by default, changing hook policy.

## Approaches

- **Native Go launcher (chosen).** One path, identity everywhere, no project writes.
- Port the script engine to Go: keeps the stand-ins and file rewriting that broke.
- `bap run` wrapping the scripts: does not remove them.

## To settle while planning

- Whether the identity service accepts `codex` and the others as agent definitions.
- Which process is attested when an agent is an npm `.cmd` wrapper.
- Whether the printed instance ID is a SPIFFE ID; it must be one.

## Registration and restricted runs

Added after approval. It refines "No identity, no start": every program that runs has an ID, and
only a registered one has a certified (`spiffe://`) ID.

### At launch

| Control plane says | What happens |
|---|---|
| Approved | Starts with a `spiffe://` ID, hooks and normal policy. |
| Blocked | Never starts. |
| Unknown or waiting | Person is asked `Request registration? [y/N]`. Yes files it and starts a restricted run. No starts nothing. A waiting request is not asked about again. |
| Unreachable | Nothing starts. |

Without a terminal there is no prompt: the launch fails unless `--request-registration` is given.
An approval applies at the next launch; a running program is not upgraded.

### Restricted run

- Its ID is `local:<host>/<definition>/<random>`, shown as uncertified. It is never a `spiffe://`
  ID and gets no grant, token or database certificate.
- It runs only inside the sandbox. No sandbox on the machine means it does not start.
- Network: the model provider's hosts for that agent, nothing else. A program with no known model
  hosts gets no network.
- Files: the workspace only. It cannot read the user's profile or credentials, so the agent signs in
  once inside its sandbox home.
- Hooks, policy and handoff apply where the program has verified hooks. A program without them may
  still run restricted, because the sandbox is the limit.

### Control plane

- A request is accepted for a program that has no role yet; the admin creates or picks the role when
  approving.
- Approval is always required. The switch that turns it off goes.
- The request records the `local:` ID, so the restricted run's activity can be linked after
  approval.
- A new version of a program is a new program: it runs restricted until approved.
- The edge's own workstation principals stop using the `spiffe://` form, so that form means
  "issued by the control plane".

### Limits

"Certified" means an approved program on an enrolled workstation, as that workstation reports it.
It is not hardware or SPIRE attestation. Nothing here stops someone running the agent directly;
managed hooks cover that.

### Proof needed first

Run Claude interactively inside the Windows sandbox, reaching only its model hosts: sign in, edit a
file, use `git status`. If it cannot work, this section comes back for a decision.
Result 2026-12-25 (Windows): sign-in worked once `platform.claude.com` was allowed. File edit and
`git status` did not work at first: Git installed under the user profile is unreadable inside the
sandbox (retry with `--read`), and Claude Code's auto mode blocked the file write because its safety
check returned no verdict (cause unknown). With `--read` and manual approval the file edit worked;
Git still exits with code 8 and no output (ADR-010: Git Bash cannot start in the AppContainer, and
git itself was untested). The real program under `Git\clangarm64\bin` does run there (2.56.1), so
only the `Git\cmd` launcher fails. Restricted runs would have to grant tool folders like
Git themselves.
On macOS the sandbox is unverified, so restricted runs are refused there.

**Proof outcome (Windows): shell commands do not work.** Sign-in and file edits do. In Claude's
PowerShell, changing into the project folder is denied and `git` prints nothing and exits with code
8, also with the real Git program first on PATH. Git Bash cannot start there (ADR-010). The cause of
the PowerShell failure is not established.

**Decided by the owner: a restricted run on Windows is files only.** It reads and edits the project
and runs no shell commands. This must be enforced and tested, not left to the failure above: a
direct `git.exe` did run in the sandbox, so the sandbox alone does not stop programs being started.

**Spike result, 2026-12-25 (Windows):** with `bapedge agent --no-children`, Claude reads
and edits, search fails (it needs a process of its own, seen in the first real restricted run), and its shell fails to start (`EUNKNOWN ... uv_spawn`). The unit test shows Windows
refuses the child. Files-only restricted runs can be enforced this way. An npm-installed agent
(`.cmd`) cannot run restricted.

### Order

Stage 1 (`bap run claude`, fail closed) is unchanged. Then the sandbox proof, then registration,
then the other agents.

## Shadow AI and offline starts (requirements, design to follow)

Stated by the owner on 2026-12-25; not yet designed or approved.

- **Shadow AI:** the aim is to bring agents already on a machine into compliance. `bapedge doctor`
  should find them (installed without managed hooks, or not registered) and fix what it can:
  install hooks, file registration requests, set the corporate mirrors. It lists what only an
  administrator can fix.
- **Offline start:** an agent that was approved before may start while the control plane is down,
  from a cache on that machine. The cache holds that machine's policy and approvals. It is signed by
  the control plane, and changes only by sync.
- Proposed, to confirm when designed: the signature covers the machine, the program hash, the policy
  and an expiry; an expired or altered cache refuses the start; revocations take effect at the next
  sync, so the expiry limits how long a revoked agent can still start. No `spiffe://` ID is made
  offline: the run gets a `local:` ID tied to the cached approval, and no central grants.

This replaces "control plane unreachable: nothing starts" for approved agents, once built. Until
then `bap run` refuses.

### Expiry (stated by the owner, 2026-12-25)

- Approvals, roles and the like all expire. The choices are 1, 3, 6, 9 and 12 months; none is
  permanent. Today an agent approval lasts at most 30 days and a role does not expire.
- Offline cache: stops 7 days after the last sync (company can change it), whatever the approval's
  own expiry. Decided by the owner.
- **Rule: everything that grants access under Zero Standing Privileges expires.** A record with no
  expiry is not accepted.

Permissions that do not expire today, found by reading the code (not an exhaustive audit):

| Permission | Where |
|---|---|
| Trusted paths, `bapedge trust --project` / `--global` | `bap-edge/internal/authz/permissions.go` (`PathPermission`) |
| Allowed egress destinations, `bapedge egress allow` | `bap-edge/internal/capability/profile.go` (`EgressAllow`) |
| Agent roles | `bap-controlplane/internal/policy/agent_approvals.go` (`AgentRole`) |
| Grant rules | `bap-controlplane/internal/policy/grant_rules.go` (`GrantRule`) |

Done for all four (roles already had it). Trusted paths and egress allows last one month unless `--months`
(on `trust` and `egress allow`) says 3, 6, 9 or 12; session trust lasts 24 hours; each grant rule is saved with its months. An expired or
undated record grants nothing. Still open: warning before expiry; an admin's own Cedar `permit` text and a
session's `approved_commands` have no expiry.
