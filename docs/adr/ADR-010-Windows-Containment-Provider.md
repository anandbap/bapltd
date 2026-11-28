# ADR-010: Containment provider for a managed agent on Windows

Date: November 27, 2026

Status: **Proposed.** Options for an owner decision. Nothing here is
implemented. Ticket: BAP-1503. Related:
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

ADR-007 decision 2 already proposes a key service installed with administrator
rights, and asks the owner whether that is acceptable. The answer affects which
options below are open.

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

## Recommendation

1. **Give option A one time-boxed attempt with a fixed exit test**, because it is
   the only option examined that meets the stated constraint and enforces both
   boundaries. In one probe run, contained: create and overwrite a workspace file,
   run a PowerShell script that succeeds inside, and have the container refuse that
   script's outside read and write.
2. **Fail the attempt** if it needs content or write access outside the workspace,
   or an administrator, or if Git Bash is a requirement.
3. **Decide now whether an administrator install is acceptable.** If it is, option
   C is the next to try if A fails. If it is not, and A fails, no examined option
   meets BAP-1503 on Windows, and either the ticket or the constraint has to change.

## Decisions needed from the owner

1. May installation require an administrator once? (Also ADR-007 question 1.)
2. Is Git Bash required, or is PowerShell enough as the only shell?
3. How much time may the AppContainer attempt take?
4. Does "no administrator, Docker or WSL" still hold for the managed path?

## Not checked

- The rest of the sandboxing page, and its
  [comparison of whole-process isolation](https://code.claude.com/docs/en/sandbox-environments),
  including whether the sandbox runtime it names supports native Windows.
- Microsoft documentation for any option.
- Anything on another Windows build, agent version or agent.
