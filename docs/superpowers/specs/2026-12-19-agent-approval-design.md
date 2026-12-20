# Design: no ID until approved

Status: rule 5 and build step 1 are built (no `register` command: a refused start records the request;
access comes from the grant rules for the name, not chosen at approval). The rest is not. The identity service will run under a separate account.

## Intent

Company tools (Claude, Copilot, later CrowdStrike) are approved automatically. Anything else
(`order-demo`, `codex-demo`) may run, but cannot call BAP-protected APIs until it is registered and
an admin approves it.

## Today

- `identity run --definition NAME` accepts any program under any name.
- `bapedge claude` does not use `identity run` (`claude_lifecycle.go`, `RunClaude`). Claude gets a
  workstation principal, not an instance ID, unless someone starts it with `identity run`. So "a
  program Claude starts gets Claude's ID" is true only in that case. The rule below is needed once
  Claude and Copilot are given instance IDs.

## Approaches

- A, what Claude launches acts as Claude: simple, but the list does not cover it. Rejected.
- **B, no ID until approved: chosen.**
- Auto-approve whatever discovery finds: rejected, every program would approve itself.

## Rules

1. **Company list** (control plane, admin only): publisher signature + product, and the access it
   gets. A match is approved automatically. Interpreters and hosts (`python`, `node`, editors) can
   never be listed.
2. **Everything else** registers: `bapedge identity register --name NAME -- COMMAND` sends the
   fingerprint of the program or script and the access it asks for.
3. **Admin approves** on the control plane (`requireAdminAuth`), never with `bapedge zsp approve`,
   which a developer runs for themselves. Approval expires (30 days at most). Access is never more
   than the workstation has. A changed fingerprint is a new request.
4. **Gate on every ID.** `identity run`, `spawn` and `--workload` refuse a name and fingerprint that
   are neither listed nor approved. The control plane refuses unknown names.
5. **Who may ask.** The identity service answers only the instance's first process, or `bapedge`
   started directly by it. An agent asks through `bapedge identity mcp`. A script it launches, or a
   shell, is refused.
6. **Agent behaviour.** For an interpreter or unknown program (the set BAP already asks approval
   for), the agent prints the command for the user to run, in the app's terminal or their own. Run
   that way it works but has no ID until registered. Git, builds and tests run as now.

Rules 1 to 5 are the control. Rule 6 is behaviour: it needs a broker refusal message and an edit to
`CLAUDE.md`, which is protected, so the user makes that edit.

## Limits

- **Same user.** The workstation credential is readable by your account, so a hostile program can
  call the control plane itself and claim an approved name. Closing this needs the identity service
  and credential under a separate account. Until then the list stops mistakes, not attackers.
- A script's imports are not fingerprinted, and the script can be changed between check and run.
- Rule 5 refuses launchers that start a second process (a Windows venv `python.exe`).
- Not checked: whether `bapedge exec` attributes a script Claude starts to Claude's principal. It
  must be checked before the build.

## New code

Publisher signature check, script fingerprinting, registration and approval (API and screen), the
gate, the caller rule, the refusal message.

## Build order

1. Registration, approval, gate and caller rule, proven with the demo: `order-demo` refused,
   registered, approved, allowed.
2. Company list by signature, after checking how Claude and Copilot are installed.
3. Separate account for the identity service.

## Out of scope

Stopping programs from running (WDAC or AppLocker). CrowdStrike runs as a system service, which the
identity service does not serve; decide that if it needs a BAP-protected API.
