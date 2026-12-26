# bap run: registration and restricted runs — implementation plan

**Goal:** `bap run <program>` gives an approved program a `spiffe://` ID and normal policy. An unknown
program can request registration and runs restricted, files only, under a `local:` ID.

**Spec:** `docs/superpowers/specs/2026-12-25-bap-run-design.md`, "Registration and restricted runs".

## Where this differs from the spec (confirm before Task 2)

- **A restricted run has no BAP hooks.** Hooks are child processes, and a files-only run may start
  none. So there is no per-edit audit; the record is the launch and its end.
- **Any program, not only the five agents:** `bap run notepad.exe` follows the same registration
  flow. `bap run -- <command>` stays the plain sandbox, with no identity. Today both forms are the
  plain sandbox.
- **Restricted runs are Windows only.** Elsewhere the request is filed and nothing starts.
- **`spiffe://` does not yet mean "issued by the control plane".** The edge still makes its own
  principal names in that form. Renaming them is a separate plan.

## Global constraints

- Control plane unreachable, or any answer not understood: nothing starts, nothing is asked.
- A `local:` ID never gets a grant, token, database certificate or identity socket.
- A restricted run reaches only its fixed model hosts; an unknown program has none. It takes no
  `--allow`, `--read`, `--env` or `--gateway`, and `BAP_GATEWAY_URL` is cleared.
- Approvals and roles expire after 1, 3, 6, 9 or 12 months. No other value, none permanent.

## Review focus

1. Answering "No" leaves no request on the control plane.
2. A second launch while pending asks nothing and files nothing.
3. A request approved under another role name still matches the next launch.
4. The program launched is the file that was fingerprinted.
5. A restricted run is never recorded under a `spiffe://` session name.
6. No terminal and no `--request-registration`: fails, files nothing.

## Task 1: prove "no child processes" can be enforced (spike, a person runs it)

The rest of the restricted run depends on this.

- `bap-edge/internal/appcontainer` and the `__shim` entry point: start the agent with Windows'
  child-process creation policy set (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`,
  `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`). It goes on the agent, not on the shim, which must
  start it. Put it behind a flag on `bapedge agent` for the spike.
- Test: a sandboxed probe tries to start `git.exe`; the start fails.
- A person checks that Claude, so restricted, still starts, signs in, reads, searches and edits.
- **Stop here if it cannot.** The fallback is Claude's own tool restrictions, which only work if the
  program cooperates. That choice goes back to the owner.

## Task 2: control plane answers with a decision

Files: `internal/api/instances.go`, `internal/api/agent_approvals.go`,
`internal/policy/agent_approvals.go`, `internal/api/agents_ui/app.js`, their tests.

- The refusal carries `decision` (`approved`, `blocked`, `pending`, `unknown`) and `request_id`.
- A request is filed only when the body has `request_approval: true`.
- A program with no role can be requested. At most 20 pending requests per workstation.
- The requested name is kept when an admin approves under another role, and both match.
- Approving can create the role. The admin chooses 1, 3, 6, 9 or 12 months, for the approval and for
  the role; `AgentRole` gets an expiry and an expired role trusts nobody.
- Existing roles without an expiry get 12 months from upgrade.
- Tests: review focus 1–3; each decision; an expired role; a month value outside the list refused.

## Task 3: edge carries the decision

Files: `internal/identityd/service.go`, `cmd/identity_start.go`, `cmd/identity_cmd.go`,
`cmd/claude_identity.go`.

- `startAgent` returns the decision and request ID as a typed error, not text to match.
- Remove the "agent approval required" path that runs the program anyway (`cmd/identity_cmd.go:201`).
- Requests are filed from a normal held launch, never from inside the sandbox, where the root process
  is `bapedge __shim` and cannot be fingerprinted.
- Tests: an unrecognised decision refuses with no prompt; a transport error refuses.

## Task 4: `bap run <program>`

Files: `cmd/run_agent.go`, `cmd/boundary.go`, `main.go`, tests.

- Any first argument that is not a flag or `--` is a program to govern. Enrollment is required.
- Unknown: prompt `Request registration? [y/N]`, default no. `--request-registration` answers yes.
- Approved: Claude as today. Another program starts with a `spiffe://` ID and no hooks, and says so.
- The four unverified agents keep today's refusal until their hooks are verified.
- Tests: review focus 4 and 6.

## Task 5: the restricted run

Files: new `cmd/run_restricted.go`, `cmd/run_restricted_test.go`.

- ID `local:<host>/<definition>/<random>`, sent with the request and printed at launch.
- Sandbox with Task 1's policy, workspace only, fixed model hosts, no identity socket.
- Sets Claude's permission mode to manual, because auto mode blocked a file write in testing.
- Records start and end under the `local:` ID.
- Tests: the built sandbox options hold each global constraint; review focus 5.

## Task 6: approval is always required (own commit)

First list everything that registers an instance while relying on approval being off (subagents,
`--workload`, `mysessions`, `scripts/*demo*.py`, `scripts/try_identity.ps1`, `tests/_instance.py`,
CI). Then remove the switch and update them.

## Live check (a person, in `ws\bapportabletest`)

Turn approval on first: the portable control plane runs in dev mode, where it is off. Stop the
portable identity service before `update.bat`. Then: unknown + No (nothing filed); unknown + Yes
(restricted); again (no prompt); approve (`spiffe://`); block (refused); control plane stopped
(refused).

## Not in this plan

Offline start and its signed cache; expiry for grant rules, trusted paths and egress; renaming
edge-made principals; `bapedge doctor`; Codex, Copilot, OpenCode and Antigravity.
