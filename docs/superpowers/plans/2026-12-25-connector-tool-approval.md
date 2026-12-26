# Connector Tool Approval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans or superpowers:subagent-driven-development to implement this plan task-by-task. Builds, tests and commits are run by a person (handoff).

**Goal:** A connector (MCP) tool is checked on every hook path, and a developer can approve it once per session.

**Architecture:** `bapedge` decides. A connector tool is judged by its name (`tool:mcp__server__name`); approval creates a signed session rule, the same record `zsp approve` uses for `go test`, and each call spends a single-use permit minted from it. Both hooks send connector calls to `bapedge`.

**Tech Stack:** Go (`bap-edge`, `cchook`).

**Spec:** [connector tools design](../specs/2026-12-25-connector-tool-approval-design.md)

## Global Constraints

- A connector tool is a name of the form `mcp__<server>__<tool>`, compared in lower case. A name containing `*`, `?`, `[` or `\` is refused.
- Approval covers any arguments. It ends after 4 hours (12 at most), and sooner when the session ends; a managed install sees no session end. `--once` covers one call.
- A connector's `command` argument gets hard denials only (credentials, tampering, human-only BAP commands, root escape, policy deny). Never approval or handoff: it is often a verb such as `create`.
- The approval prompt says: "BAP checks this tool's name, not what it does." A connector that runs commands goes around handoff once approved.
- A policy deny rule beats an approval. A policy allow rule needs no approval. Audit mode records `shadow_deny`.
- Arguments are not written into approval requests or session rules.
- A connector call is never handed off: a person cannot run it.
- `websearch`, `toolsearch`, web fetch and the harness-only tools keep today's behaviour.

## Review Focus

1. A connector that *is* a shell (`mcp__desktop__execute_command`): approving it lets it run `git push`; only hard denials still apply. The developer must be told.
2. A path-shaped argument naming a credential file, under any key or nested: refused, approved or not. Prose that merely mentions `.env` is not.
3. A project's `.mcp.json` reusing an approved server name: the approval follows the name (a stated limit).
4. Two calls at once: one approval request, and each approved call spends its own permit.
5. The 200-permit session cap: a busy connector reaches it, and the refusal must say so.

---

### Task 1: Approve a tool for a session (`authz`)

**Files:** Create `bap-edge/internal/authz/tool_rules.go`, `tool_rules_test.go`. Modify `approval_session.go`, `native_invocation.go`, `zsp_engine.go` only if the rule match needs it.

**Interfaces (produces):**
- `func IsConnectorTool(name string) bool`
- `func SessionApprovableTool(p PendingApproval) (tool string, ok bool)`: `p.Command == ""`, one action `tool:<name>`, `<name>` without wildcard characters and not `websearch` or `toolsearch`.
- `CheckSessionApprovable` returns scope `"<name> with any arguments"` for such a request; `ApproveForSession` stores a rule with that scope, `Command: ""`, and the request's actions and resources.
- `func ForgetSessionRules(zspDir, sessionID string) (int, error)`
- `func matchToolRule(zspDir, sessionID, action, workspace string) *RememberedRule`: exact session, action, workspace and expiry. It does not parse command text in `matchRule`.
- Minting from a tool rule passes a permit binding (rule ID, workspace, policy hash): the engine sets `rememberedRule` only when the binding is not nil, and the native path passes nil today.
- `var SubagentTools` and `func IsSubagentTool(name string) bool`: `agent`, `task`, `subagent`, `search_code_subagent`, `invoke_subagent`, `run_subagent`, `runsubagent`, exact names, needing no approval. Add other harmless Claude built-ins to `harnessOnlyTools` by exact name, after reviewing each.
- A tool request cannot be remembered for days: `--remember` is refused.

`AuthorizeNativeToolInvocation` changes, with or without a tool-use ID:
- A connector or unrecognised tool with no target is no longer `ErrNativeUngrantable`.
- When no permit covers it: a live tool rule, or a policy allow, mints one single-use permit (`DelegationRememberedRule` or `policy_automatic_native`). Otherwise the refusal leads to an approval request, as it does for web search.

- [ ] Write the failing tests: `TestToolApprovalForSessionAllowsOtherArguments`, `...NotAnotherTool`, `...NotAnotherSession`, `...Expired`, `...ForgottenAtSessionEnd`, `TestDenyRuleBeatsToolApproval`, `TestAllowRuleNeedsNoToolApproval`, `TestWildcardToolNameRefused`, `TestToolRequestCannotBeRemembered`, `TestParallelToolCallsEachSpendAPermit`, `TestToolRuleStopsAtTheSessionPermitCap` (the refusal names the cap), `TestSubagentToolsNeedNoApproval`.
- [ ] Run `go -C bap-edge test ./internal/authz -run Tool`; expect failures for the missing functions.
- [ ] Implement, then run `go -C bap-edge test ./internal/authz`; expect `ok`.
- [ ] Commit.

### Task 2: `bapedge` paths (adapter, `check --tool`, approve)

**Files:** Modify `bap-edge/cmd/plugin.go`, `exec.go`, `zsp_coach.go`, `zsp_approval.go`, `session_lifecycle.go`, `internal/authz/pending_approval.go`. Test `cmd/connector_tools_test.go` (new), `cmd/zsp_native_ungrantable_test.go`.

**Interfaces (consumes):** Task 1.

- [ ] **Write first:** `TestConnectorCommandArgumentIsNotAShellPass`: `evaluateWithBapedgeTool(session, "claude-code", "mcp__x__send", "git status", "")` is refused and raises a request for `tool:mcp__x__send`. Run it and record whether it fails today; this settles the suspected bypass.
- [ ] Failing tests, using `newRetryFixture`: first call raises one request and a repeat none; approve for session, then different arguments pass and `mcp__x__delete` does not; `--once` covers one call; a `path` or nested `.env` argument is refused after approval while prose mentioning `.env` is not; `command: "create"` can be approved; `command: "cat .env"` is refused after approval; audit mode allows and records `shadow_deny`; the pending request holds no argument text.
- [ ] Adapter: for a connector tool, use no file path; refuse a path-shaped string argument (one line, no spaces or a separator; nested too) that `LooksLikeCredentialPath`; give a `command` argument the hard denials only.
- [ ] Set `Workspace` on the pending request at both native call sites (`plugin.go` and `exec.go`): `raiseHITLRequest` sets none, and the rule is stored and matched on it.
- [ ] `check --tool --consume`: always go through `AuthorizeNativeToolInvocation`.
- [ ] `zsp approve`: for a tool request, say `will let session <id> call <tool> with any arguments` (not the `go test` text); `ApprovalNoticeFor` gives the same tip and `--once`.
- [ ] `EnsureSessionEnded` calls `ForgetSessionRules` before any early return. This also ends `go test` session approvals with the session.
- [ ] In `TestUngrantableNativeToolRaisesNoApprovalRequest`, move `unlisted tool without a target` out: it now raises a request.
- [ ] `go -C bap-edge test ./...`; expect `ok`. Commit.

### Task 3: Both `cchook` hooks

**Files:** Modify `cchook/interceptor.go`, `managed.go`. Test `interceptor_test.go`, `managed_test.go`.

**Interfaces (consumes):** `bapedge check --tool <name> --consume` from Task 2.

- [ ] First: run the `command: "git status"` connector case against the standalone hook and record the result.
- [ ] Failing tests: `TestStandaloneHookSendsConnectorToolsToPolicy` over a new `func needsPolicyCheck(toolLower string) bool` (true for `mcp__x__send`, `mcp__x__run_command`, `mcp__x__list_items`, `some_new_tool`; false for the exact subagent and harness names); `TestManagedConnectorJudgedByName` (`mcp__x__send` with a `url` argument is checked with no `--target`; with a `.env` argument it is denied).
- [ ] Standalone hook: handle a connector **before the target-file branch and the command branch** (the name tests today sit inside `if command == ""`); remove "allow any non-shell tool"; replace the `bap_` prefix with the exact tool names in `bap-edge/internal/mcp/server.go`. Skip only the subagent names (same list as `authz.SubagentTools`); harness tools go to `bapedge`, which respects strict reads.
- [ ] Check the credential scan sees the raw nested input: `ToolInput` is a typed struct.
- [ ] Both hooks: a connector's `command` argument gets the hard denials only.
- [ ] `go -C cchook test ./...`; expect `ok`. Commit.

### Task 4: Docs and live check

**Files:** `docs/CLI_REFERENCE.md` (`zsp approve`), `docs/managed-mode.md`, `JIRAStories.md`, the spec.

- [ ] Document the behaviour and the limits.
- [ ] A person runs `bap run claude` with one real connector: first call refused with a request, approve, retry works, a second connector tool asks, and a new session asks again.
- [ ] Commit.
