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
* `bapgateway` reads the marker too and listens on 127.0.0.1:19090 (see Gateway below).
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

## Gateway (approved and written 2026-12-26; developer reports it worked, including a real grant spent by `demo-gateway`)

Use: `<folder>\start-gateway.cmd` (`start-gateway.sh` elsewhere) after the server is running. The headings
below describe the state before this change.

### Today, from reading the code

* A gateway run from the folder shares the regular one's process file (`~/bin/.bapstate`), so its `stop` can
  stop the regular gateway, and a failed start on a busy port overwrites that file.
* It takes its config from the current folder upward before its own folder, so a project can redirect it.
* It listens on all interfaces, on 9090, and inherits tokens such as `BAP_GITHUB_TOKEN`.
* The control plane refuses grant consumption without a gateway token, and the sandbox sets none.
* Blocked-egress messages hard-code `http://localhost:9090`, which is the regular gateway.
* A portable reinstall or uninstall offers to stop every BAP-named process on the machine, the regular
  install's included (`stop_running_bap_processes`).

### Approaches

| Approach | Trade-off |
|---|---|
| **The gateway reads the marker (recommended)** | Holds however it is started; one more copy of the marker check. |
| A start script passes flags and variables | No Go change, but `bapgateway stop` run directly still reaches the regular one. |
| Leave the gateway out of portable installs | Smallest, but nothing to test the gateway with. |

### Design

* **Marker:** `bap-gateway/portable.go`, applied first in `main`. State goes to `<folder>/.bapstate`, config is
  read only from there, and the current-folder fallbacks for the process file and audit log are skipped. It
  does not change directory, so relative `--apis` and certificate paths keep working.
* **Address:** 127.0.0.1:19090.
* **Inherited settings:** the regular install's gateway variables are removed, including its server address,
  tokens, secret, issuer, APIs, MCP and TLS settings, and the GitHub and backend tokens. It gets its own
  signing secret, which only covers credentials it brokers.
* **Gateway token:** the installer writes `<folder>/server/.bap-gateway-token` if absent; the control plane and
  gateway both read it. Not the admin token, and not inside `start-server`, which a reinstall keeps.
* **Clients:** `bapedge` and the hook take the gateway address from the folder's config, as they do the server
  address, and the egress messages use it.
* **Installer:** portable `gateway_url`, a `start-gateway` script, uninstall removes it and the token, and a
  portable reinstall or uninstall stops only programs running from the folder.

### Done when

Both gateways run at once; the sandbox `stop` leaves the regular one running; and a real grant is consumed
through the sandbox gateway (a health check does not prove the token works).

Not covered: Envoy (port 10000), and `--apis` or GitHub forwarding in the sandbox unless you supply them.

## Envoy demo (written 2026-12-26; developer reports it worked)

With Docker or Podman running and the sandbox server started: `start-envoy`, `demo-envoy`, `stop-envoy` in the
folder. Envoy listens on 127.0.0.1:19000 and asks the sandbox server about each request. The demo shows no
token (401), one grant (200) and the same grant again (403). The scripts run from the source checkout that
installed them. Stop Envoy before uninstalling.

The older demo (`envoy/demo_envoy.py`) now sends the gateway token to the records route and gets its grant
the same way; it needs `BAP_ADMIN_TOKEN`. Changed 2026-12-26; developer reports it worked on Windows with
Docker, and that the SPIFFE Envoy demo, which shares `envoy/envoy.yaml`, still works.

## Done when

Unit tests cover the marker for all three programs, and a live run (install, start, enroll, one approved
command) leaves `~/bin`, `~/.bap` and the credential store unchanged.
