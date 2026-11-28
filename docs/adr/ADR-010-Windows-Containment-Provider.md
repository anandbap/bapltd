# ADR-010: Containment provider for a managed agent on Windows

Date: November 27, 2026

Status: **Proposed.** Options, and a degraded mode for machines where none
contains the session. The mode is not implemented. Ticket: BAP-1503. Related:
[ADR-007](ADR-007-Workload-Identity-And-Managed-Launch.md),
[ADR-009](ADR-009-Contained-Agent-Sign-In.md).

## Question

How should the whole agent session be contained on Windows, given that Claude Code
does not currently work inside the AppContainer that `bap run` creates?

## What a provider must do

| Requirement | Source |
|---|---|
| Apply containment before agent code runs, to the agent and its children | BAP-1503 acceptance |
| Keep files outside the workspace and credentials inaccessible, also with hooks disabled | BAP-1503 acceptance |
| Allow network only through the approved route | BAP-1503 acceptance |
| Fail launch if containment cannot be applied; clean up on termination | BAP-1503 acceptance |
| Let permitted workspace operations succeed | BAP-1503 acceptance |
| Run natively without administrator rights, Docker or WSL | Stated user constraint, [JIRA_STORIES.md](../../JIRA_STORIES.md) (ADR-001, BAP-1011) |
| Support identifying one running instance | [ADR-007](ADR-007-Workload-Identity-And-Managed-Launch.md) decision 3, written for AppContainer |
| Support both PowerShell and bash | [Owner direction](#owner-direction-november-27-2026) |

ADR-007 decision 2 proposes a key service installed with administrator rights. The
[owner direction](#owner-direction-november-27-2026) below rules that out for the
machines considered here.

## What was observed

One machine (Windows build 26300), Claude Code 2.1.330, scripted tool calls from
a fake model. Details are in
[ADR-009](ADR-009-Contained-Agent-Sign-In.md#comparison-run).

| Contained in AppContainer | Result |
|---|---|
| Model round trip through the forwarded socket | Worked |
| Read a workspace file | Worked |
| Create or overwrite a workspace file | Refused by the agent as a "sensitive file" |
| Git Bash | Could not start: access denied creating an object under `\BaseNamedObjects` |
| PowerShell tool | Ran a `Write-Output` but reported exit 5; did not find `./probe.ps1` |
| Files outside the workspace | Not read or written. Shown refused by the container for a plain command shell, not through the agent's tools |
| Provider reached directly | Refused by the egress proxy |

The same steps worked uncontained. Why writes and PowerShell fail is **not
established**.

## The agent's own sandbox

BAP could configure the agent's built-in sandbox if it met the requirements. From
its [documentation](https://code.claude.com/docs/en/sandboxing), read in part on
November 27, 2026 (the page was cut off after about a third):

| Documented | Effect here |
|---|---|
| Supported on macOS, Linux and WSL2. On native Windows commands run unsandboxed | Not an option for this question |
| It contains shell commands only. File tools, MCP servers and hooks run outside it | Even on WSL2 it does not contain the whole session, so it is option F |
| Managed settings can require it and make the agent exit if it cannot start (`sandbox.failIfUnavailable`) | Useful where it is supported |
| For isolating the whole agent process it points to containers, virtual machines or a separate sandbox runtime | Matches options D and E. The runtime was not examined |

## Options

"General knowledge" means not checked against documentation or tested here.

| Option | Admin | Docker or WSL | Outside files | Network route | Agent tools | Evidence |
|---|---|---|---|---|---|---|
| A. Keep AppContainer and adapt | No | No | OS enforced | OS enforced | Three failures to solve | Observed |
| B. Restricted token and Job Object | No | No | **Not protected** from reads | **Not restricted** | Likely work | Source; tools are general knowledge |
| C. Separate local account | Install | No | File permissions | Needs a firewall rule | Likely work | General knowledge |
| D. Virtual machine (Windows Sandbox or Hyper-V) | Install | No | Strong | To be designed | Likely work | General knowledge |
| E. Linux in WSL2 or a container | Install | **Yes** | Strong if configured | Strong if configured | Likely work | Source for renderers; rest general knowledge |
| F. Contain only the agent's commands | Depends | Depends | Agent itself unconfined | Agent itself unconfined | Depends | Changes the ticket |

### A. Keep AppContainer and adapt

- Keeps the working parts: no administrator rights, tested file and network
  boundaries, per-run Job Object, the forwarded model socket.
- Git Bash needs an object that the container was denied. No fix is known, so
  PowerShell would be the only shell.
- A guess, untested: the agent and PowerShell fail because they cannot inspect the
  folders above the workspace. If so, the fix grants the container some access to
  those folders. That widens the boundary, and changing folders the user does not
  own would need an administrator.
- Risk: the three failures found came from a handful of operations. Toolchains
  (package managers, compilers, git) are untested.

### B. Restricted token and Job Object

- This is what [`bapedge exec`](../../bap-edge/internal/sandbox/sandbox_windows.go)
  uses today: administrative privileges are removed and the process stays at medium
  integrity, so the user's files remain readable.
- It does not meet the file or network requirements. Choosing it means changing
  BAP-1503, not meeting it.

### C. Separate local account

- The agent runs as a different Windows user that has access to the workspace and
  not to the developer's profile. It is an ordinary logon, so path checks and
  shells are expected to behave normally.
- Creating the account and restricting its network need an administrator at
  install. This could share the install step that ADR-007 decision 2 proposes.
- Open: how the launcher starts processes as that account, workspace ownership of
  new files, one account per instance or a shared one (instance identity), and
  whether per-account firewall rules can force the approved route.

### D. Virtual machine

- The strongest separation here, and the closest to an unmodified Windows inside.
- Needs a Windows edition with the feature and an administrator to enable it. Tools
  must be present inside. Startup time, workspace sharing, forcing the network
  route and delivering the model socket are all unexamined.

### E. Linux in WSL2 or a container

- Renderers for [bubblewrap and Docker](../../bap-edge/internal/capability/providers.go)
  exist. Linux acceptance is still open, and neither has the model socket.
- **Conflicts with the stated user constraint.** The developer's Windows
  toolchains are replaced by Linux ones. WSL's ability to start Windows programs
  would have to be shut off.

### F. Contain only the agent's commands

- The agent runs normally and only the commands it starts are contained. Its own
  file tools, MCP servers and hooks are then outside the boundary, which is what
  BAP-1503 set out to close. The agent's built-in sandbox has this shape.

## Owner direction, November 27, 2026

- Assume administrator rights, Docker and WSL are **not available**.
- **Both PowerShell and bash** are required.
- BAP must **still work**, in a degraded mode.

What follows:

- Options C, D and E are unavailable. A does not meet the shell requirement,
  because Git Bash could not start in the AppContainer. No other bash was tried.
- On such a Windows machine no examined option contains the session. The managed
  path stays unavailable, as BAP-1501 requires when a capability is missing, and
  the key service of ADR-007 decision 2 cannot be installed. **BAP-1503 is not met
  there.**

## Proposed: degraded mode

**Principle: where BAP cannot enforce on the machine, it allows less from that
machine and relies on checks the machine cannot override, at the control plane and
the resource.** It is a separate path with its own limits, not a weaker version of
the managed one.

"Degraded" already means three things in this repository: a daemon without
administrator rights, an offline broker using cached policy, and a session with
silent hooks. So this proposes its own field, `containment: session | none`, shown
to people as "degraded: not contained".

### Entering the mode

- **Chosen, never a fallback.** Organization policy allows it for a team or
  workspace. A failed `bap run` keeps failing; it does not continue uncontained.
- **Visible.** The developer is told at session start, and every grant and receipt
  carries the value.
- **Decided by the control plane.** A session is `none` unless the control plane
  verifies an attestation. A client's own report can lower this, never raise it.

### What runs on the machine

| Concern | In degraded mode | Limit | State |
|---|---|---|---|
| Agent with its bash and PowerShell tools | Runs as the developer | Nothing confines it | Both worked uncontained in the comparison run |
| Agent file tools | BAP hooks check each call | Only while the agent runs the hooks | Exists |
| Commands through `bapedge exec` | Policy tiers, approvals; restricted token and Job Object except under `bapsh` | Command text policy is advisory (ADR-001); the token only removes privileges | Exists |
| Environment of brokered commands | Credential-looking variables removed | Files with credentials stay readable | Exists |
| Files outside the workspace | Refused to the agent's file tools | A program or script can read and write them | Not a boundary |
| Network | Proxy variables point at the BAP egress proxy | A program can ignore them | The broker does not set them today |
| Records | Receipts, session coverage, resource records | Local records are self-reported | Partial |

### What a degraded session may do

| Operation | Rule |
|---|---|
| Read, edit, build and test in the workspace, in bash or PowerShell | Allowed under current policy |
| Read a protected resource | Short-lived grant, only for data the owner has marked as acceptable on an uncontained machine. Default: none |
| Write to a protected resource | A person approves each operation at the control plane, with a fresh sign-in or second device. Single use, bound to that exact operation |
| Deploy, change administration, retrieve secrets | Refused |

The reason: any process of the developer can use what an uncontained session holds.
The local `bapedge zsp approve` command checks that an agent is not running it,
but on such a machine that check is not a boundary, so it must not authorize a
protected write.

### What BAP may claim

| May say | May not say |
|---|---|
| Actions routed through BAP are checked and recorded | The agent is contained |
| Protected resources require a grant, and writes a person's approval, once items 2 to 4 are built | Files, credentials or the network are isolated |
| | A particular agent instance performed an action |
| | Hooks cannot be disabled |

### To build, in order

1. **Report what was applied.** Done for
   [`bapedge exec` receipts](../../bap-edge/cmd/exec.go): `sandbox_profile` was a
   constant naming the restricted token, including for refused commands, for the
   `bapsh` shell, which applies none, and when the token or Job Object failed. It
   now says `not-executed`, `none`, `windows-restricted-token-no-job`,
   `windows-job-only` or `windows-restricted-token`. The command still runs when
   either protection fails; whether it should is open. `bapsh` commands remain
   without a restricted token or Job Object.
2. Carry `containment` in sessions, grants and receipts; the control plane sets it.
   Done for control-plane [sessions](../../bap-controlplane/internal/session/store.go)
   and [grants](../../bap-controlplane/internal/authz/grants.go), including consume
   responses and the dashboard. Every value is `none`, because no attestation is
   verified. Not done: receipts, telling the developer at session start, and
   organization policy for entering the mode. Nothing enforces the value yet.
3. Issue and enforce grants by that value. The
   [issuer library](../../bap-controlplane/internal/workload/issuer.go) is not part
   of the product yet.
4. A control-plane approval for degraded writes. The current inbox covers
   control-plane escalation requests only.
5. Point the agent and brokered commands at the egress proxy.
6. An end-to-end test: bash and PowerShell work; an unapproved protected write is
   refused; with hooks disabled the resource still refuses it.

Until items 2 to 4 exist, degraded sessions get **no protected writes**.

Owner decision, November 27, 2026: do not enforce that yet; writes continue as
today. The approval path for item 4 is designed in
[ADR-011](ADR-011-Approving-Degraded-Writes.md).

## Decisions needed from the owner

1. Which data, if any, may a degraded session read?
2. May it write to protected resources with per-operation approval, or not at all
   in the first release?
3. Who may approve, and with what sign-in?

## Not checked

- The rest of the sandboxing page, and its
  [comparison of whole-process isolation](https://code.claude.com/docs/en/sandbox-environments),
  including whether the sandbox runtime it names supports native Windows.
- Microsoft documentation for any option.
- Anything on another Windows build, agent version or agent.
