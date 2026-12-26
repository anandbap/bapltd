# Connector tools: checked everywhere, approved per session

Status: built 2026-12-25; Go tests and a live check passed.

## Why

A connector (MCP) tool can send, change or delete, and BAP treats it differently by hook:

- The standalone hook (`cchook/interceptor.go`) allows a non-shell tool that names no command or target.
- `bap run claude` and the managed hook refuse it, and no approval or rule can allow it.
- The adapter reads `tool_input.command` as a shell command whatever the tool is, so a connector call
  may pass as a harmless local read. From reading the code; the first test settles it.

Goal: one answer on every hook path, and a person can say yes once per tool per session.

## Approaches

| Approach | Trade-off |
|---|---|
| **Extend BAP's session rules (chosen)** | Signed, audited, revocable, and already how `zsp approve` works for `go test`. New matching code for tools. |
| Have the client ask (`permissionDecision: ask`) | Little code, but no BAP record, and each client decides what "ask" means and when to skip it. |
| Administrator allow list only | No prompts, but someone must maintain it, and unlisted tools stay blocked. |

## Behaviour

1. The first call to a connector tool is refused with an approval request naming the exact tool
   (`mcp__slack__send_message`). A repeat of the call raises no second request.
2. `bapedge zsp approve <id>` in the developer's terminal allows that tool, **with any arguments**, for
   that session. `--once` allows one call.
3. It ends after 4 hours (`--hours`, 12 at most), and sooner when the session ends. Under a managed
   install only the time limit applies: that hook never sees the session end.
   `bapedge zsp coach list` shows it and `forget` removes it.
4. An administrator's policy rule for the tool wins: deny refuses even after an approval; allow runs it
   without asking.
5. Audit mode allows the call and records `shadow_deny`.
6. Arguments are not stored in the approval request. They could hold message text or secrets, and showing
   the first call's values would suggest the approval covers only those.

## Rules

- **Classify by tool name first.** A connector tool is judged by its name. A `command` argument gets only
  the refusals that no approval can lift (credentials, tampering, human-only BAP commands, a path outside
  the workspace, policy deny): it is often a verb such as `create`, not a shell command. Only known
  file tools have `path` read as a file. Path-shaped arguments that
  name a credential file are refused.
- **One classifier, in `bapedge`.** `cchook` sends it every tool that is not a known shell or file
  tool, replacing its "allow any non-shell tool" branch and its `bap_` prefix exemption.
- **The rule matches** the session and the full tool name, exactly. A name with a wildcard character is
  refused.
- **One single-use permit per call**, minted from the rule, as for session command rules.
- **Harmless tools** that need no approval are listed by exact name, and every path uses the same
  subagent list.
- **Other unrecognised tools** (a client's new built-in) follow the same approval. Today the first two
  paths refuse them and the standalone hook allows them.

## Limits

- A server name comes from its configuration and does not prove which server it is.
- Approving a send or delete tool covers every send or delete it makes that session. The policy's
  `*:delete` patterns do not match tool names.
- A session may mint 200 permits in total, so a busy connector can reach the cap. The refusal must say so.
- The managed hook uses the client's own session ID, which a resumed conversation keeps. Rules are
  removed when the session ends, and the time limit covers a session that never ends cleanly.
- Tool names are read in the `mcp__server__tool` form (Claude Code; Codex not verified).
- BAP checks a tool's name, not what it does. Approving a connector that runs commands goes around
  handoff for that tool: it could run `git push`. The approval prompt says so.

## Tests

- A connector call carrying `command: "git status"` still needs tool approval (written first).
- The first call raises one request; a repeat raises none.
- After approval, other arguments pass. Another tool, another session, an expired rule and an ended
  session do not.
- `--once` covers one call. A deny rule beats an approval.
- The three hook paths give the same answer.
- The first case of `TestUngrantableNativeToolRaisesNoApprovalRequest` changes: it asserts today's refusal.

## Not in this change

Quieter approval prompts (next), per-server approval, approvals that outlast a session, and limits on a
connector's arguments.
