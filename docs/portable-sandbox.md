# BAP portable sandbox

A try-out copy of BAP that lives in one folder. It runs beside a regular install without touching it.

Commands below are for PowerShell, run from the sandbox folder. On Linux and macOS use the `.sh` scripts.

## What you can do

| You want to | Do this |
|---|---|
| Run the BAP server | `.\start-server.cmd` (leave it running) |
| Connect the sandbox to it | `python .\enroll.py` (once, server running) |
| Check what is connected | `.\bapedge.exe status` |
| Watch an agent being governed | see [Governed agent](#governed-agent) |
| Run the gateway | `.\start-gateway.cmd` (server running) |
| Spend a grant at the gateway | `.\demo-gateway.cmd` (gateway running): refused without one (401), allowed once (200), refused again (403) |
| Show Envoy in front of the server | see [Envoy demo](#envoy-demo) |

## First run

1. In one terminal: `.\start-server.cmd`
2. In a second: `python .\enroll.py`

## Governed agent

Use a throwaway project. From the BAP source folder, add the sandbox hooks to it:

```powershell
python scripts\bap_install.py --portable --dir "$env:USERPROFILE\bap-portable" --workspace-hooks --workspace "$env:USERPROFILE\bap-portable-demo"
```

Then, from that project, in a terminal where the agent has its own settings (you sign in again):

```powershell
$env:CLAUDE_CONFIG_DIR = "$env:USERPROFILE\bap-portable-claude"; claude
```

Ask it to run `git status` (allowed), then `python hello.py` (stops with a request ID). Approve in your
own terminal, then ask the agent to retry:

```powershell
& "$env:USERPROFILE\bap-portable\bapedge.exe" zsp approve req-xxxx
```

To let the agent run a command once you approve it (by default you run it yourself):

```powershell
& "$env:USERPROFILE\bap-portable\bapedge.exe" config set --approval ask --global
```

Reinstalling resets this.

## Envoy demo

Needs Docker or Podman running, Python with `cryptography`, and the BAP source folder that installed the
sandbox. The server must be running.

1. `.\start-envoy.cmd` (downloads the Envoy image the first time)
2. `.\demo-envoy.cmd`
3. `.\stop-envoy.cmd`

The demo shows three calls through Envoy:

| Call | Result |
|---|---|
| No token | refused (401) |
| A grant for this one request | allowed (200) |
| The same grant again | refused (403), because it was single use |

## Addresses

| Program | Sandbox | Regular install |
|---|---|---|
| Server | 127.0.0.1:18080 | 8080 |
| Gateway | 127.0.0.1:19090 | 9090 |
| Envoy | 127.0.0.1:19000 | 10000 |

## Files

* `.bapstate` - the client's settings, keys and audit log.
* `server` - the server's database and `.bap-gateway-token`. Treat them as secrets. The server's admin token and keys are kept outside this folder, in `bap/controlplane/portable-<hash>` under your OS configuration directory.

## Good to know

* `setup`, `heal`, `doctor` and similar are refused here, because they change your user profile.
* Your regular hooks still check an agent unless it has its own `CLAUDE_CONFIG_DIR`, as above.
* Keep the folder outside your projects, or an agent could edit it.

## Remove it

Run `.\stop-envoy.cmd` if Envoy is running, stop the server and gateway with Ctrl+C, then delete the folder
(and `bap-portable-demo` and `bap-portable-claude` if you made them).
