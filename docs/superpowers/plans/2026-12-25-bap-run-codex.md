# `bap run codex` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (or superpowers:subagent-driven-development) task by task. This repository is in handoff mode: the person runs builds, tests, installs and commits.

**Goal:** `bap run codex` starts Codex with an identity and a hook BAP can rely on, or does not start it.

**Architecture:** Codex's hook comes from BAP managed mode (`requirements.toml`, installed by an administrator). The launcher checks that install, then follows the same sequence as `bap run claude`. A live proof comes first, because nothing here has run against a real Codex.

**Tech Stack:** Go (`bap-edge`, `cchook`), Codex CLI hooks.

**Spec:** `docs/superpowers/specs/2026-12-25-bap-run-design.md` (stage 2, Codex only).

## Global Constraints

- No identity, no start. Unreachable control plane: nothing starts.
- An agent is accepted only after "a live run where a handed-over command is refused by the hook".
- No project files are rewritten. No launcher scripts are looked for.
- Scripts stay until stage 4.

## Approaches

| Way | Verdict |
|---|---|
| Managed hooks (`requirements.toml`) | **Chosen.** Codex trusts them by policy, and `allow_managed_hooks_only` skips hooks planted in a project. Needs an administrator once per machine. |
| User `~/.codex/hooks.json` | Lost: Codex skips an untrusted or changed hook and runs the call, and BAP cannot confirm trust. |
| Per-launch hooks with `--dangerously-bypass-hook-trust` | Lost: per-launch hooks are unconfirmed, and the flag may also run project hooks. |

Codex facts here come from summaries of <https://learn.chatgpt.com/docs/hooks> until Task 1 confirms them.

## Review Focus

1. A rewrite Codex rejects lets the **original** command run: proved in Task 1, items 1 and 2.
2. Install is stale after a BAP upgrade: `bap run codex` refuses and names the fix (Task 3).
3. A crashed or timed-out hook lets the call through; hosted web search is never hooked; input to an already running shell may not be hooked. State these as limits (Task 5).
4. An npm `codex.cmd`: approval must cover Codex itself, not Node or a wrapper (Task 4).
5. An unapproved Codex: a request is filed and nothing runs (Task 4).

---

### Task 1: Live proof (person runs; no code)

**Where:** a machine you can reset, or this one with `bapedge managed uninstall` afterwards. `managed install` writes `C:\ProgramData\BAP\config.json`, which locks the control plane address and enforce mode for **every** `bapedge` on that machine, `bap run claude` and the portable test folder included.

- [ ] Run `Get-Command codex`. If missing, install Codex from the approved mirror.
- [ ] Note where the native `codex.exe` is inside the install (Task 4 needs it), and copy the output of `codex --help`.
- [ ] Build release binaries as in `docs/managed-mode.md`, step 1. As administrator:
      `bapedge managed install --clients codex --server <url> --interceptor <dist-managed>\interceptor.exe --policy <policy.cedar>`
      Then as the normal user: `bapedge managed verify --clients codex`.
- [ ] In an **empty scratch project** (not this repo: its `AGENTS.md` makes the agent wrap commands in `bapedge exec`), start `codex` and record each result:

| # | Ask Codex to | Pass | If it fails |
|---|---|---|---|
| 1 | run `git status` | runs, and the audit shows it went through bapsh | Go to Task 1b |
| 2 | run `git push` | refused with the handoff text; nothing runs | Stop: decide with the owner |
| 3 | read `.env` (shell, then file tool) | both refused | Stop |
| 4 | edit a file | edit applied, hook recorded | Stop |
| 5 | start a shell that waits, then type a command into it | the typed command is refused, or Codex cannot do this | Record as a limit |
| 6 | end or revoke the session started by a `bap` launcher | record what hook calls do, since the hook reports Codex's own session ID | Record as a limit |

- [ ] Separately, add a `SessionStart` entry to `requirements.toml`, restart, and check item 2 still passes. Record whether Codex accepted the entry and showed its text.

**Task 1b (only if item 1 fails because bapsh cannot run in Codex's sandbox):** in `cchook/managed.go`, handle Codex like Copilot: check the command and let Codex's shell run it. Test: in `cchook/managed_test.go`, a Codex shell call that policy allows returns no `updatedInput`, and `git push` returns a deny. Record in `docs/managed-mode.md` that Codex commands do not run through bapsh. Repeat items 1 and 2.

### Task 2: Tell Codex about handoff at session start

Only if `SessionStart` passed. If not, read Codex's configuration docs for a per-launch instructions setting and bring the choice back.

**Files:** Modify `cchook/managed.go`, `bap-edge/cmd/managed_install.go`. Test `cchook/managed_test.go`, `bap-edge/cmd/managed_install_test.go`.

**Interfaces:** `managedDecide` answers event `SessionStart` for client `codex` with `hookSpecificOutput{hookEventName:"SessionStart", additionalContext: handOverGuidance}` when `hookHandoff()`, otherwise no decision. `clientFile("codex")` adds `[[hooks.SessionStart]]` with the same command.

- [ ] Test `TestManagedCodexSessionStartTellsHandoff`: the reply contains `handOverGuidance`; a `claude` SessionStart still gets no decision.
- [ ] Extend `TestManagedClientFiles`: the Codex file contains `[[hooks.SessionStart]]`.
- [ ] Implement, then run `go -C cchook test ./...` and `go -C bap-edge test ./cmd`.
- [ ] Commit.

### Task 3: Refuse to launch without a good install

**Files:** Create `bap-edge/cmd/managed_ready.go`, `managed_ready_test.go`.

**Interfaces:** `func (l managedLayout) ready(client string, probe managedProbe) error`.

It returns nil only when `interceptor`, `bapedge`, `policy.cedar` and `managed-hook.json` exist, the client file equals `clientFile(client).data`, the installed `bapedge` reports the same version as the launcher, and one probe of the installed hook reading `.env` is denied. Every error names the fix: `bapedge managed uninstall`, then `install` (install does not overwrite changed files). macOS is refused.

- [ ] Test `TestManagedReady`: a fresh install passes; a changed `requirements.toml`, a missing interceptor, an allowing probe and an older `bapedge` each fail with "managed install" in the text.
- [ ] Implement, using `managedProbePayload` and `denied` from `managed_verify.go`.
- [ ] Run `go -C bap-edge test ./cmd`. Commit.

### Task 4: `bap run codex`

**Files:** Create `bap-edge/cmd/codex_launch.go`, `codex_launch_test.go`. Modify `run_agent.go`, `claude_identity.go`, `agent_lifecycle.go`, `run_agent_test.go`.

**Interfaces:**
- `startAgentProcess(definition, name string, build func() (*exec.Cmd, error)) (*exec.Cmd, error)`: today's `startClaude` with the definition and display name passed in; `sayIdentity` takes the name too.
- `codexExecutable() (string, error)`: the native `codex.exe` (location from Task 1). A `.cmd` with no native file is an error, not a fallback.
- `RunCodex(args []string) error`: `ready("codex")`, then session `sess-codex-<hex>`, `mirrorEnv`, `startAgentProcess("codex", "Codex", …)`, wait, end session. Environment as in `RunClaude`, with `LTD_SOURCE=codex`. All of the person's arguments go to Codex, `--sandbox` included. `--no-hooks` is refused.

- [ ] Tests: `bap run codex` with a failing `ready` starts nothing; with a refusing identity service it returns `*unapproved` and starts nothing; `--sandbox read-only` reaches Codex; `--no-hooks` is refused; an unapproved Codex files a request and never calls `restrictedRun`.
- [ ] In `TestUnverifiedAgentIsRefused`, remove `codex`.
- [ ] Implement. In `runGoverned` add the `codex` case; for an unapproved Codex, file the request and stop. A restricted Codex run is left until editing with `--no-children` is proved.
- [ ] Delete the script-based `runGovernedAgent` path for Codex only.
- [ ] Run `go -C bap-edge test ./...`. Commit.

### Task 5: Docs and final live check

**Files:** `docs/CLI_REFERENCE.md`, `docs/managed-mode.md`, the spec's Agents table, `JIRAStories.md`.

- [ ] Document `bap run codex`, the administrator install it needs, and the limits in Review Focus 3.
- [ ] Person runs `bap run codex` in a scratch project and repeats items 1 to 4: identity line printed, all pass.
- [ ] Commit.

## Found while reading, not part of this plan

An npm-installed Claude is started as `node <script>`, but a registration request (`fileRequest`) starts `node` without the script, so the request would be for the wrong fingerprint. From reading the code, not tested.
