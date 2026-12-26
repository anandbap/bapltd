# `bap run copilot` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans or superpowers:subagent-driven-development to implement this plan task-by-task. Builds, tests and commits are run by a person (handoff).

**Goal:** `bap run copilot` starts GitHub Copilot CLI with a BAP identity and a hook it cannot switch off, or does not start it.

**Architecture:** The same shape as `bap run codex`: the administrator-installed hook from `bapedge managed install` (Copilot's `policy.d`), a readiness check, then a held start and identity. The launcher code is shared with Codex, not copied.

**Tech Stack:** Go (`bap-edge`, `cchook`), Copilot CLI.

**Spec:** [bap run design](../specs/2026-12-25-bap-run-design.md)

## Global Constraints

- "Verified" means a live run where a handed-over command is refused by the hook. An agent that has not passed is refused by `bap run`, never started ungoverned.
- **No identity, no start.** An unapproved Copilot files a request and does not run.
- Windows and Linux only (`managed install`).
- Copilot CLI is not installed on this machine, and no line of this plan has been tried against it.

## Approaches

| Approach | Trade-off |
|---|---|
| **Managed `policy.d` hook, native launcher (chosen)** | GitHub documents that `disableAllHooks` does not turn these off. Needs an administrator install. |
| Plugin or user-level hook (`plugins/copilot`) | No administrator, but the person or the repository can switch it off. |
| Keep `run_copilot_cli_bap.*` | No hook at all today; writes session and rule files into the project. |

## What GitHub documents (read 2026-12-25)

[Hooks reference](https://docs.github.com/en/copilot/reference/hooks-configuration), [install](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli), [programmatic reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference).

- Admin hooks load from `C:\ProgramData\GitHub\Copilot\policy.d\*.json`, `/etc/github-copilot/policy.d/*.json` and `HKLM\Software\Policies\GitHub\Copilot`.
- A `preToolUse` hook that crashes or exits non-zero denies the call. **A hook that times out lets it through**, admin hooks included. BAP denies at 25 s; the installed `timeoutSec` is 60.
- `--allow-all`, `--yolo` and `COPILOT_ALLOW_ALL` turn off Copilot's own permission prompts.
- `COPILOT_HOME` moves the user configuration.
- Not documented: which PowerShell runs the hook, whether there is a background server, whether the npm package is a native program, and the network hosts.

## Review Focus

1. **BAP says nothing when it allows.** Copilot shell commands are checked and then run in Copilot's own shell, not bapsh. With `--allow-all` there is no second gate, so the launcher refuses it.
2. A handed-over command (`git push`, `python x.py`) may not be refused by `check` the way bapsh refuses it.
3. A tool name BAP does not know (`view`, `edit`, `create`, a subagent's tools) must be denied, not passed.
4. A slow machine: a hook that times out lets the call run.
5. `/delegate` and `--remote` move work to GitHub, where no hook of ours runs. A flag can be refused; a slash command cannot.

---

### Task 1: Prove Copilot's behaviour (no code)

**Person needs:** a Copilot subscription, and Copilot CLI from an approved source (`winget install GitHub.Copilot`, or the corporate npm mirror).

**Files:** a test folder under `..\bapportabletest` (outside the repository); record results in this plan.

- [ ] Put a hook in a throwaway `COPILOT_HOME`, in the form `clientFile("copilot")` writes, pointing at the portable `interceptor.exe`. Note where the sign-in is stored: GitHub says the system credential store, which this folder does not isolate.
- [ ] Ask Copilot to read `.env` (refused), read `readme.txt` (allowed), run `git status` (runs), run `git push` (handed over), and edit a file (works).
- [ ] Record the payload's tool names and fields; each tool name must map in `managedChecks`.
- [ ] Make the hook command exit 1: the call must be refused. Add `disableAllHooks` to the project: record what it skips.
- [ ] Record `copilot --help`, which process does the work (and whether it outlives quitting), and the path of the program that is actually run.
- [ ] **Stop here** if `.env` is not blocked, `git push` is not refused, or there is no single program to give an identity to. Bring the choice back.

### Task 2: One launcher for managed agents

**Files:** Modify `bap-edge/cmd/codex_launch.go`, `managed_ready.go`; create `managed_launch.go`. Test `managed_ready_test.go`, `codex_launch_test.go`.

**Interfaces:**
- `func (l managedLayout) ready(client string, probe managedProbe) error`, replacing `codexReady`. Codex's probe is unchanged. Copilot's sends `git status` and requires exactly `{}`: a broken or unconfigured hook answers with a deny. It runs the command as installed, with `powershell -NoProfile -NonInteractive -Command` or `sh -c`.
- `runManagedAgent(spec managedAgent, args []string) error`, where `managedAgent` holds `client`, `name`, `refuse(args []string) error`, `args(args []string) []string` and `executable() (bin string, env []string, err error)`.

- [ ] Test `TestCopilotReady`: `{}` passes; empty output, a deny and a shell parse error fail.
- [ ] Move `RunCodex`'s body into `runManagedAgent`; the existing Codex tests stay green.
- [ ] `go -C bap-edge test ./cmd`. Commit.

### Task 3: `bap run copilot`

**Files:** Create `bap-edge/cmd/copilot_launch.go`, `copilot_launch_test.go`. Modify `run_agent.go`, `agent_lifecycle.go`, `run_agent_test.go`, `agent_lifecycle_test.go`, `main.go`.

**Interfaces:**
- `RunCopilot(args []string) error` calls `runManagedAgent`; session `sess-copilot-<hex>`, `LTD_SOURCE=copilot`.
- Executable: the native `copilot.exe` found in Task 1. A script or wrapper is an error.
- Refused: `--allow-all`, `--yolo`, `--allow-all-tools`, `--allow-all-paths`, `--allow-all-urls`, `--assisted-approval`, `--remote`, `--connect`, `--acp`, `--server`, `--plugin-dir`, `--config-dir`, plus anything Task 1's `--help` shows that switches hooks off or moves the run. `COPILOT_ALLOW_ALL` and `COPILOT_ASSISTED_APPROVAL` are removed from the child's environment.
- Unapproved: `runUnapproved` treats `copilot` like `codex` (no restricted run).

- [ ] Tests: each refused argument; a failing `ready` starts nothing; an unapproved Copilot never calls `restrictedRun`; the two variables do not reach the child.
- [ ] Delete the script path for the Copilot CLI only; the `run_copilot_ide_bap.*` scripts stay.
- [ ] `go -C bap-edge test ./...`. Commit.

### Task 4: Docs and live check

**Files:** `docs/CLI_REFERENCE.md`, `docs/managed-mode.md`, the spec's Agents table, `JIRAStories.md`.

- [ ] Document the command, the limits in Review Focus 1, 4 and 5, and "not yet proven on a real install".
- [ ] Add Copilot to the real-install proof waiting in `JIRAStories.md`.
- [ ] Commit.
