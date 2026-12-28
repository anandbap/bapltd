# Pilot gate P1: clean-machine check

Gate P1 in [LEADERSHIP_PILOT_PLAN.md](LEADERSHIP_PILOT_PLAN.md): install, sign in and report on clean Windows
machines, with no local fixes. Run this on **two** machines (or two fresh VMs or new Windows users).

**Rule for the run:** when a step fails, write down what you saw and stop that section. Do not repair anything
by hand: a repair is the finding.

## Before you start

- [ ] A control plane both machines can reach over HTTPS, and its address. `localhost` will not do.
- [ ] Company sign-in (Entra or Okta) set up on it. With Google or GitHub community sign-in you can run
      everything, but step 3 does not count for the gate.
- [ ] Admin access to its dashboard.
- [ ] On the clean machine: Windows, Python 3.9+, Git, Claude Code signed in, and any Git repository to work in.
- [ ] The machine is clean: `Test-Path $env:USERPROFILE\.bapstate` prints `False`, and `Get-Command bapedge`
      finds nothing.

Set the address once per terminal:

```powershell
$cp = "https://YOUR-CONTROL-PLANE"
```

## 1. Install

```powershell
pip install bap-ltd==1.16.4
```

```powershell
bap install --server $cp --require-release-manifest
```

- [ ] Both finish without errors. A release manifest refusal is a finding.

Open a **new** terminal (the installer changes PATH) and set `$cp` again.

## 2. Sign in

```powershell
bap login --server $cp --type laptop
```

- [ ] The browser shows your company sign-in, and the terminal names your email.

## 3. Check the machine

```powershell
bap doctor
```

```powershell
bapedge daemon status --json
```

```powershell
bapedge plugin status
```

- [ ] The server is `$cp`, the daemon is running, a heartbeat succeeded, and the Claude plugin is installed.
- [ ] The dashboard's Workstations view shows this machine **once**, under your email.

`bap doctor` may still say partial until step 4 passes. That is expected.

## 4. A real Claude session reports

In your Git repository:

```powershell
bapedge onboarding begin
```

Within 15 minutes, start a **new** `claude` session there, paste the printed prompt, approve what Claude asks in
the normal way, and let it finish. Then:

```powershell
bapedge onboarding check --require
```

- [ ] It reports `reporting_probe_observed`.
- [ ] The session appears in the dashboard with the prompt's `git status`.

## 5. Survives a reboot

Restart Windows, sign in, and change nothing.

```powershell
bapedge daemon status --json
```

- [ ] The daemon is running and a new heartbeat arrives, without `bap login` or `bap install`.
- [ ] The dashboard still shows this machine once.
- [ ] Step 4 passes again.

## 6. Survives a daemon crash

```powershell
Get-CimInstance Win32_Process -Filter "name='bapedge.exe'" | Select-Object ProcessId, CommandLine
```

End the **daemon** (not the one whose command line says `supervise`) with `Stop-Process -Id <ProcessId>`, wait
30 seconds, and run the status command again.

- [ ] A new daemon is running, and the machine is still listed once.

## 7. Failures are visible

Each of these must show as partial or as an error, never as healthy. Note what each one showed.

| Case | How | What you saw |
|---|---|---|
| Hooks off | Save `{"disableAllHooks": true}` as `$env:TEMP\nohooks.json`. Run `bapedge onboarding begin`, do step 4 with `claude --settings $env:TEMP\nohooks.json`, then `onboarding check --require` | |
| Signed out | `bap logout`, then `bap doctor` and the dashboard | |
| Wrong server | `bap login --server https://wrong.invalid --force`, then `bap doctor` | |
| Unsupported client | Work in the repository with an agent BAP has no plugin for, then look at the dashboard | |

An expired identity is part of the gate too. It cannot be forced from the workstation, so record it as **not
tested** unless you can shorten the session lifetime on the control plane.

Sign in again afterwards (step 2).

## 8. Remove

```powershell
bap uninstall
```

- [ ] No `bapedge` process remains after a reboot.

## Result

| | Machine 1 | Machine 2 |
|---|---|---|
| Date, Windows version | | |
| 1 Install | | |
| 2 Company sign-in | | |
| 3 Machine check | | |
| 4 Claude reports | | |
| 5 Reboot | | |
| 6 Daemon crash | | |
| 7 Visible failures | | |
| 8 Remove | | |
| Anything you had to fix by hand | | |

**P1 passes** when both machines pass 1 to 7 with nothing fixed by hand. The expected 20-person roster
([PILOT_ROSTER_COVERAGE.md](PILOT_ROSTER_COVERAGE.md)) is a later step and not part of this run.
