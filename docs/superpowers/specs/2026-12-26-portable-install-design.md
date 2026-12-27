# Portable install: server and client in one folder

Status: approved and written 2026-12-26. The developer reports that the tests and the sandbox install, server
start and enrollment worked, and so did an approved command from a project with the sandbox hooks, run by an
agent with its own settings folder (`CLAUDE_CONFIG_DIR`). Approval messages now write the folder's full path, and `bapedge` run in a
terminal prints a sandbox header (developer reports working).

## Use

    python scripts/bap_install.py --portable --dir <folder>
    <folder>\start-server.cmd          (start-server.sh elsewhere; leave it running)
    python <folder>\enroll.py          (second terminal)

## As built, and known limits

* The server keeps its files in `<folder>/server` and listens on 127.0.0.1:18080 only.
* `enable`, `setup`, `onboarding`, `heal`, `doctor` and `plugin` (other than `adapter`) are refused in a
  portable folder, because they change agent settings in the user profile.
* Project hooks call the folder's `interceptor` by full path, and refuse an agent command that runs any
  other `bapedge`, naming the right path. A person typing a bare `bapedge` still gets the regular install.
* `BAP_ADMIN_TOKEN` is cleared; the sandbox server's token is in `<folder>\server\.bap-admin-token`.
* `bapgateway` does not read the marker, and the sandbox config points at the usual port 9090.
* The folder is protected from agents only by being outside the workspace, as `~/bin` is. A project opened
  on a parent of the folder, or `bap trust` on it, removes that protection.
* Not checked: the identity service and daemon next to a running regular install, and agent plugins other
  than the Claude Code and Codex project hooks.

## Intent

A sandbox install for trying BAP: the control plane and the client install into one chosen folder, run from
it, and write nothing to the regular places (`~/bin`, `~/.bap`, the Windows credential store). Removing the
folder removes the sandbox.

Not a goal: a second production install, or a way around a company's managed configuration.

## Today

`bap/bap_install.py --portable --dir <folder>` puts the programs, plugins and `.bapstate` in the folder.
From reading the code, the running programs do not know this: without `BAP_STATE_DIR` they use
`~/bin/.bapstate`, may copy settings from `~/.bap`, and may keep the proof key in the credential store. The
installer does not set up or start the control plane, whose database and admin token land in the folder it
is started from.

## Approaches

| Approach | Trade-off |
|---|---|
| **A marker file beside the programs (chosen, proposed)** | A few lines at each program's start; works for hooks and direct runs. |
| Start scripts that set `BAP_STATE_DIR` | No program change, but anything started without the script silently uses the real install. |
| Each path lookup learns "portable" | Precise, but many places to change and easy to miss one. |

The marker must be its own file, not the presence of `.bapstate`: a regular install also has
`~/bin/.bapstate` beside the programs.

## Design

The installer writes `bap-portable` into the folder. At start, `bapedge`, the hook (`interceptor`) and the
control plane look for it beside their own executable.

**Client and hook**, when it is there:

* set `BAP_STATE_DIR` to `<folder>/.bapstate`, replacing any inherited value, and clear `BAP_ZSP_DIR`,
  `BAP_POLICY_DIR`, `BAP_CONFIG` and `BAP_CREDENTIALS`. Existing behaviour then follows: the proof key stays
  in the folder, logout leaves other installs' credentials alone, the folder's grants are protected, and
  child processes inherit it;
* read no settings from the user's profile (`~/bin`, `~/.bap`, `~/.ltd`), and copy nothing from them;
* still obey machine-wide managed configuration (`ProgramData`, `/etc/bap`), including a locked control plane.

**Control plane**, when it is there: change to the folder and set `BAP_STATE_DIR`, so the database, signing
key, admin token and process file stay inside it.

**Installer**: `--portable --dir <folder>` also installs the control plane, picks port 18080 (so a regular
server can keep running), and writes `start-server` and `enroll` scripts. It refuses a folder inside a
workspace, where an agent could rewrite the programs or the marker.

**Uninstall**: stop the programs running from the folder, then delete the folder.

## Agent hooks (open question)

Hooks go only into projects chosen with `--workspace-hooks`. A regular install's user-wide hooks still run
there too, so both check each call and the regular one records it. Full separation needs the agent started
with its own settings folder (`CLAUDE_CONFIG_DIR=<folder>/claude`), which means signing in to the agent again.
Proposed: document that as an option, not the default.

## To confirm while building

* `MigrateLegacy` and the hook's credential fallbacks must be skipped in portable mode.
* The identity service's socket and the daemon's port do not collide with a running regular install.

## Done when

Unit tests cover the marker for all three programs, and a live run (install, start, enroll, one approved
command) leaves `~/bin`, `~/.bap` and the credential store unchanged.
