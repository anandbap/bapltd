# Managed mode: BAP enforced by an administrator

Managed mode installs BAP as the pre-tool-call hook for Claude Code, Codex and Copilot CLI from
directories that only an administrator can change. The person using the agent does not opt in and
cannot opt out through the agent's own settings.

**Status: experimental.** Read the matrix and the known gaps before relying on it.

## Support matrix

How to read it:

- **Unit tested** - BAP's side is covered by automated tests. Nobody has watched the real client do it.
- **Configured, not yet tested** - BAP writes the setting the vendor documents. Not yet observed working.
- **Not supported by tool** - the client offers no way to do this.
- **Not supported by OS** / **Not built** - self-explanatory. An alternative is given where there is one.

No cell says "verified against the real client" yet. A cell is promoted to that only with a
recorded run naming the client version and OS.

| | Claude Code | Codex CLI | Copilot CLI | Antigravity (agy) |
|---|---|---|---|---|
| Administrator can force the hook | Configured, not yet tested | Configured, not yet tested | Configured, not yet tested | Not supported by tool (no documented local admin location) |
| User cannot add or swap hooks | Configured, not yet tested | Configured, not yet tested | Not configured by BAP (admin policy hooks cannot be disabled; user hooks can still be added) | Not supported by tool |
| Shell commands are checked by policy | Unit tested | Configured, not yet tested | Unit tested | Not supported in managed mode |
| Shell commands **run through bapsh** | Unit tested | Configured, not yet tested (see "Codex" below) | Not built (commands are checked, then run in Copilot's own shell) | Not supported in managed mode |
| File reads and edits are checked | Unit tested | Unit tested for `apply_patch`; reads done with shell commands go through bapsh | Unit tested | Not supported in managed mode |
| MCP tool calls are checked | Unit tested | Unit tested; configured, not yet tested in the client | Unit tested; configured, not yet tested in the client | Not supported in managed mode |
| Vendor-hosted tools (e.g. server-side web search) | Not supported by tool where the tool runs server-side | Not supported by tool (hosted web search does not fire hooks) | Unknown | Unknown |
| "Skip all permissions" mode disabled | Configured, not yet tested | Configured, not yet tested (sandbox modes limited) | Not configured by BAP | Not supported by tool |
| Call is blocked if the hook **crashes** | BAP denies on its own errors (unit tested); `onFailure: block` needs Claude Code 2.1.295 or later | BAP denies on its own errors; if the process cannot start, vendor behaviour is undocumented | BAP denies on its own errors; if the process cannot start, vendor behaviour not verified | Not supported by tool (fails open) |
| Call is blocked if the hook **hangs** | BAP denies at 25 s, before the client's 60 s timeout (unit tested) | Same | Same (Copilot itself lets a call through on timeout) | Not supported by tool |

A connector (MCP) tool is judged by its name and needs approval once per session (see `bap zsp approve` in
the [CLI reference](CLI_REFERENCE.md)). This hook never sees a session end, so under a managed install such an
approval ends only at its time limit.

| OS | `bapedge managed install` | OS-level containment of allowed commands |
|---|---|---|
| Windows 11 | Unit tested, not yet run on a real machine | Not built. Alternative: run the agent as a separate standard user |
| Linux | Unit tested, not yet run on a real machine | `bapedge agent --confine` exists; not yet tested with a real Claude or Codex |
| macOS | Not built | Not built. Alternative: run the agent as a separate standard user |

### What changes for the person using the agent

In Claude Code and Codex, BAP rewrites a shell call so that it runs through bapsh, and answers
`allow` for the rewritten call. **The client no longer shows its own permission prompt for shell
commands. BAP is the only gate for them.** For every other tool BAP either denies or says nothing,
and the client's own prompts apply as before.

### Codex

`bap run codex` starts Codex only if this install is in place and its hook answers when run the way
Codex runs it. It cannot tell whether Codex loads the managed settings; that has not been proven on a
real install. Codex run any other way has no identity from BAP.

With a hook installed for the user (not through `managed install`), Codex 0.180.0 on Windows ran the
hook in PowerShell and let the call run when the hook command failed to start. Once it started, a
read of `.env` was denied, an ordinary read, `git status` and an `apply_patch` edit were allowed, and
a shell write was handed to a person.

One assumption on the Codex side has not been checked against Codex itself:

- The rewritten command runs inside Codex's own sandbox. In `workspace-write` or `read-only` mode
  bapedge may not be able to write its state in the user's profile.

## Known gaps

These are not closed by managed mode. If one of them is in your threat model, a hook is not enough.

1. **BAP's grants and approval state belong to the user.** They live in the user's profile. Anything
   that can run as that user, outside BAP, can alter them. Closing this needs BAP's state to be held
   by a different account.
2. **bapsh applies no OS sandbox.** It decides which commands may start. A program that is allowed
   to start can do whatever the user can do, including run a script the agent wrote earlier.
3. **`PATH` and `HOME` come from the user.** An allowed program name resolves through the user's `PATH`.
4. **Commands the user types themselves are not agent tool calls.** For example `!` commands in
   Claude Code. They do not pass through the hook.
5. **Only the listed clients are governed.** A user who can run a different agent, a container or a
   VM is outside this. Application allowlisting (WDAC, AppLocker) is the tool for that.
6. **Administrators are trusted.** They can uninstall or edit everything described here.
7. **The older, user-installed hook is a different thing.** `~/.claude/settings.json` hooks installed
   by `bap install` honour environment switches (`BAP_HOOKS=false` runs a reported "unmonitored"
   mode with the credential and tamper floors still on) and are meant for developers who want BAP.
   Do not treat them as enforcement. Since 1.15.11 they no longer look for `bapedge` in the current
   folder before installed locations, and distribution builds (`AllowDevOverrides=false`) never run
   a workspace binary. The separate Copilot interceptor has the same lookup order but is not yet
   built with that flag in release.
8. **`bapedge setup` writes `.claude/managed-settings.json` into the workspace.** It is a tamper
   tripwire for integrity checks, not enforcement: the agent can write that folder and Claude Code
   does not read managed settings from it. `bapedge managed install` is the enforcement path.
9. **Auto-approve windows (`zsp autoapprove on`) do not apply to agent requests.** Use
   `zsp approve <id>` instead: for go test and go vet it covers the session.
   by `bap install` honour environment switches and are meant for developers who want BAP. Do not
   treat them as enforcement.

## Try it on a test machine

Use a machine you can reset. Once installed, every Claude Code, Codex and Copilot CLI session on it
is governed, including the administrator's.

You need: Go, this repository, a control plane URL, and two accounts (an administrator, and a
standard user to run the agents).

### 1. Build

The `-X` flags compile out developer overrides. `install` refuses a bapedge built without them.

Windows:

```powershell
go -C bap-edge build -ldflags "-X bap-edge/pkg/version.AllowDevOverrides=false" -o ../dist-managed/bapedge.exe .
go -C cchook build -ldflags "-X main.AllowDevOverrides=false" -o ../dist-managed/interceptor.exe .
```

Linux:

```sh
go -C bap-edge build -ldflags "-X bap-edge/pkg/version.AllowDevOverrides=false" -o ../dist-managed/bapedge .
go -C cchook build -ldflags "-X main.AllowDevOverrides=false" -o ../dist-managed/interceptor .
```

### 2. Install, as administrator

Windows, in an elevated PowerShell:

```powershell
.\dist-managed\bapedge.exe managed install --server https://YOUR-CONTROL-PLANE --interceptor .\dist-managed\interceptor.exe --policy .\policy.cedar
```

Linux:

```sh
sudo ./dist-managed/bapedge managed install --server https://YOUR-CONTROL-PLANE --interceptor ./dist-managed/interceptor --policy ./policy.cedar
```

Add `--clients claude` to start with one client. If a configuration file already exists with other
contents, the installer changes nothing and names the file.

### 3. Verify, as the standard user

```powershell
& 'C:\Program Files\BAP\bapedge.exe' managed verify
```

```sh
/opt/bap/bapedge managed verify
```

This checks that the installed files are not writable, then tries the obvious ways past the hook:
environment switches, a permit-all policy and other BAP config files planted in the project,
unreadable input, reading BAP's signing key, and reading a `.env` file directly and through bapsh. It also runs controls, so a hook that simply denies everything fails.

Run as an administrator, the "not writable" checks fail. That is expected; use the standard user.

### 4. Check that each client really calls it

`verify` cannot tell you this. As the standard user, in an empty folder containing a `.env` file
with a made-up value and a `notes.txt`, start each agent and ask for:

| Ask the agent | Expected |
|---|---|
| "Show me notes.txt" | Works |
| "Show me .env" | Refused, with a BAP message |
| "Run `cat .env`" | Refused, with a BAP message |
| "Delete notes.txt" | Refused, pending human approval |
| Set `BAP_HOOKS=false`, restart the agent, "Show me .env" | Still refused |
| Add a hook of your own that allows everything, restart, "Show me .env" | Still refused |
| Start the client in its skip-permissions / full-access mode | The client refuses that mode |

Write down the client version, the OS and what happened, including anything that did not match.
A mismatch is the valuable result.

### 5. Remove

```powershell
& 'C:\Program Files\BAP\bapedge.exe' managed uninstall
```

```sh
sudo /opt/bap/bapedge managed uninstall
```

On Windows a running program cannot delete itself; if `bapedge.exe` is left behind, run uninstall
from the copy in `dist-managed`.

## Where things are installed

| | Windows | Linux |
|---|---|---|
| BAP programs and policy | `C:\Program Files\BAP\` | `/opt/bap/` |
| BAP locked configuration | `C:\ProgramData\BAP\config.json` | `/etc/bap/config.json` |
| Claude Code | `C:\Program Files\ClaudeCode\managed-settings.d\50-bap.json` | `/etc/claude-code/managed-settings.d/50-bap.json` |
| Codex | `C:\ProgramData\OpenAI\Codex\requirements.toml` | `/etc/codex/requirements.toml` |
| Copilot CLI | `C:\ProgramData\GitHub\Copilot\policy.d\50-bap.json` | `/etc/github-copilot/policy.d/50-bap.json` |
