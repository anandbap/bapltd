# `bap run claude` Implementation Plan (stage 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** `bap run claude` is the only way to launch Claude, and it does not start without an identity.

**Architecture:** `RunRun` dispatches to the existing Go launcher (`RunClaude`) when its first argument is an agent name. The identity fallback is removed, and the direct launch commands go.

**Tech Stack:** Go (`bap-edge`).

**Spec:** `docs/superpowers/specs/2026-12-25-bap-run-design.md`

## Global Constraints

- No project files are written by a launch. No PATH stand-ins.
- No identity, no start. The identity is a SPIFFE ID (`spiffe://<td>/role/<definition>/session/<random>`).
- `bap run [--provider P] -- <command>` is unchanged.
- An agent not yet verified is refused, never started.
- A person runs tests, builds and commits (`CLAUDE.md`); the agent hands over the commands.

## Review Focus

- `bap run -- claude` must stay the sandbox, not the governed launch (Task 1).
- `bap run Claude` / `claude-code` must launch Claude (Task 1).
- `bap run codex` must say it is not yet supported and start nothing (Task 1).
- An identity reply without a `spiffe://` ID must stop the launch (Task 2).
- `BAP_AGENT_SANDBOX=1` or `--sandbox` must be refused, not start without identity (Task 2).

---

### Task 1: `bap run <agent>` replaces the direct commands

**Files:**
- Create: `bap-edge/cmd/run_agent.go`, `bap-edge/cmd/run_agent_test.go`
- Modify: `bap-edge/cmd/boundary.go` (`RunRun`), `bap-edge/main.go` (agent cases, `requiresEnrolledWorkstation`), `bap-edge/cmd/agent_lifecycle.go` (`RunClient`), the usage text in `main.go`

**Interfaces:**
- Produces: `func GovernedAgentName(arg string) (string, bool)`: canonical name (`claude`, `codex`, `copilot`, `opencode`, `antigravity`) for any accepted alias, case-insensitive. `func runAgentLaunch(agent string, args []string) error`: `RunClaude(args)` for claude; otherwise the error `bap run <agent> is not supported yet: its hooks are not verified`.

- [ ] **Step 1: Write the failing test** `TestGovernedAgentName`: `claude`, `Claude`, `claude-code` → `claude`; `agy` → `antigravity`; `--`, `--provider`, `ls` → not an agent. `TestUnverifiedAgentIsRefused`: `RunRun([]string{"codex"})` returns an error containing `not supported yet`.
- [ ] **Step 2: Implement.** In `RunRun`, check `args[0]` before `fs.Parse`. In `main.go` delete the top-level agent cases; `requiresEnrolledWorkstation("run", args)` is true when `args[0]` is an agent. In `RunClient` delete the launch actions, keeping `login`, `logout`, `status`, `list`.
- [ ] **Step 3: Verify.** `cd bap-edge; go test -count=1 . ./cmd` → `ok`. Fix main-package tests that expect the removed commands.
- [ ] **Step 4: Commit** "Launch agents with bap run".

### Task 2: No identity, no start

**Files:**
- Modify: `bap-edge/cmd/claude_identity.go`, `bap-edge/cmd/claude_lifecycle.go` (`RunClaude`), `bap-edge/cmd/claude_identity_test.go`, `bap-edge/cmd/claude_startup_windows_test.go`

**Interfaces:**
- `startClaude` keeps its signature; every `startRegistered` error returns `Claude was not started: <cause>`.

- [ ] **Step 1: Change the tests first.** In `TestClaudeGetsAnInstanceOfItsOwn`: the fake returns `spiffe://bap.internal/role/claude/session/abc`; `waiting for approval`, `control plane unreachable` and `service cannot start` now expect no child and an error containing `Claude was not started`; add `not a SPIFFE ID` (`inst-1`) with the same expectation. The Windows startup test gets a fake identity service instead of a failing one. Add `TestSandboxedClaudeLaunchIsRefused`: `RunClaude([]string{"--sandbox"})` errors.
- [ ] **Step 2: Implement.** Remove the "running without one" branch. In `startRegistered`, abort the held process unless the ID starts with `spiffe://`. In `RunClaude`, replace the `RunAgent` branch with an error: the sandboxed agent registers no identity yet.
- [ ] **Step 3: Verify.** `go test -count=1 ./cmd` → `ok`.
- [ ] **Step 4: Commit** "Do not start Claude without an identity".

### Task 3: Child environment

**Files:**
- Modify: `bap-edge/cmd/claude_environment.go`, `bap-edge/cmd/claude_lifecycle.go`
- Create: `bap-edge/cmd/mirrors.go`, `bap-edge/cmd/mirrors_test.go`

**Interfaces:**
- `func mirrorEnv(nexusURL, dir string) ([]string, error)`: nil when `nexusURL` is empty. Otherwise writes `settings.xml`, `.npmrc`, `pip.ini` into `dir` and returns `MAVEN_ARGS=-s "<settings.xml>"`, `NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_REGISTRY=<url>/repository/npm-group/`, `PIP_CONFIG_FILE`, `PIP_INDEX_URL=<url>/repository/pypi-group/simple`. File contents copy `Initialize-CorporateMirrors` in `scripts/bap_launcher_engine.ps1`; Maven mirrors `<url>/repository/maven-public/`.
- The launcher calls it with `os.Getenv("BAP_NEXUS_URL")` and `filepath.Join(state.Dir(), "mirrors")`.

- [ ] **Step 1: Failing tests** `TestNoMirrorWithoutAURL` (nil, no files) and `TestMirrorEnv` (the five variables above with `https://nexus.example/` — no doubled slash — and three files).
- [ ] **Step 2: Implement**, and add to the child environment `PATH=<current PATH><list separator><folder of bapedge>`. The folder goes last so it shadows nothing.
- [ ] **Step 3: Verify.** `go test -count=1 ./cmd` → `ok`.
- [ ] **Step 4: Commit** "Give the governed agent bapedge and the configured mirrors".

### Task 4: Callers, docs and the live check

**Files:**
- Modify every user of the removed commands: `bap/cli.py`, `bap/review_session_impl.ps1`, `bap/run_claude_scenarios.ps1`, `scripts/run_claude_scenarios.ps1`, `scripts/install_bap_global.ps1`, `scripts/check_launchers_posix.sh`, `scripts/review_session.sh`, `review_session.sh`, `docs/CLI_REFERENCE.md`, `docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md`, `docs/DEMO_5_MINUTE_STORY.md`, `DEMO_CLAUDE_CODEX_ZERO_TRUST.md`

- [ ] **Step 1:** Replace `bap claude` / `bapedge claude` with `bap run claude`. Where text offers another agent, say it is not supported by `bap run` yet.
- [ ] **Step 2: Verify** no match is left for `(bap|bapedge) (claude|codex|agy|antigravity|copilot|opencode)\b` outside `docs/superpowers` and history documents.
- [ ] **Step 3: Live check** (a person, control plane running, after `.\update_binaries.ps1`): in a new empty git repository run `bap run claude`. Expect `BAP Claude: identity spiffe://…` and no hook errors. Ask it to run `git status`, add a file and commit: status shows, the commit is handed over. Then stop the control plane and run `bap run claude` again: `Claude was not started`.
- [ ] **Step 4: Commit** "Document bap run claude".

## Later plans

2. codex, copilot (note: an npm `.cmd` wrapper makes `cmd.exe` the attested process; solve before codex). 3. opencode, antigravity. 4. Delete the scripts.
