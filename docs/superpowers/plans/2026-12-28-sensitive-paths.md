# Sensitive paths Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An agent's change to a CI file, or to a path an administrator listed, needs a person.

**Architecture:** A change to a sensitive file becomes its own action, `fs:sensitive:write`, on a resource naming the
file. The two resolvers (`ResolveZSPActionAndResource`, `ResolveZSPCommandChecks`) produce it, so the existing
approval, handoff and audit flows apply. `bapsh` repeats the check with the real folder and expanded arguments.
Part 2 adds a signed company list.

**Tech Stack:** Go (`bap-edge`, `cchook`, `bap-controlplane`), dashboard JavaScript. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-28-sensitive-paths-design.md`

## Global Constraints

- Action `fs:sensitive:write`; unreadable list `fs:sensitive:unknown`. Resource `repofile://` + lower-case,
  slash-separated path (workspace-relative; absolute when outside), matched exactly.
- Built in, at any depth: `.github/workflows/`, `.github/actions/`, `CODEOWNERS`, `.github/CODEOWNERS`,
  `docs/CODEOWNERS`.
- Never auto-approved. Files already refused (`nativeProtectedTarget`) stay refused and are not reclassified.
- Session file rules apply to file edits only, never to shell commands.
- Company list: at most 50 entries; a workspace-relative file, or a folder ending `/`; no wildcard, absolute path
  or `..`.
- Tests and commits are run by a person (CLAUDE.md). "Run" and "Commit" steps are handed over, in PowerShell.

## Review Focus

- `cd .github/workflows; echo x > ci.yml`: refused by `bapsh` (Task 6).
- A client that sends no tool-use ID: still asks, and its file rule still works (Tasks 3 and 4).
- Reading `ci.yml` through `read_file`, `show_file` or `get_file`: no prompt (Task 1).
- `apply_patch` run from inside `.github/workflows`: the target is resolved against that folder (Task 7).
- A trusted folder outside the workspace: a sensitive file there is not allowed by trust alone (Task 7).

---

## Part 1: built-in list (edge; ships alone)

### Task 1: Classifier

**Files:**
- Create: `bap-edge/internal/authz/sensitive_paths.go`, `sensitive_paths_test.go`
- Modify: `bap-edge/internal/authz/protected_targets.go`

**Interfaces:**
- Produces: `const SensitiveWriteAction = "fs:sensitive:write"`, `SensitiveUnknownAction = "fs:sensitive:unknown"`;
  `var CompanySensitivePaths = func() ([]string, error) { return nil, nil }`;
  `SensitiveFile(p, dir, workspaceRoot string) (resource string, ok bool, err error)`;
  `ModifiedTargets(args []string, dir string) []string`;
  `SensitiveChecks(args []string, dir, workspaceRoot string) []ZSPActionCheck`;
  `isReadTool(tool string) bool`.
- `ModifiedTargets` is the operand logic moved out of `ProtectedCommandTarget`, plus the operands of `git mv` and
  `git rm`. `ProtectedCommandTarget` calls it and behaves as before.
- `SensitiveFile` uses the same candidates as `IsProtectedTarget` (lexical, canonical, wildcards, NTFS
  spellings). A parent folder of a built-in path counts: `.github`, `.github/workflows`.

- [ ] **Step 1: Failing tests**

```go
func TestSensitiveFileBuiltins(t *testing.T)   // true: ".github/workflows/ci.yml", ".GitHub/Workflows/CI.yml", "repo/.github/actions/a/action.yml", "CODEOWNERS", "docs/CODEOWNERS", ".github", "ci.yml" with dir=.github/workflows, ".github/workflows/*.yml"
                                               // false: ".github/dependabot.yml", "workflows/ci.yml", "src/CODEOWNERS.md", "policy.cedar", ".claude/settings.json"
func TestSensitiveResourceNamesTheFile(t *testing.T) // "repofile://.github/workflows/ci.yml"; a link to it gives the same resource
func TestSensitiveChecks(t *testing.T)         // mv .github x; cp a .github/workflows/; sed -i s/a/b/ CODEOWNERS; git mv x .github/workflows/x.yml; rm; none for cat
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/authz -run Sensitive`. Expected: build failure.
- [ ] **Step 3:** Implement the interfaces above.
- [ ] **Step 4:** Run `go -C bap-edge test ./internal/authz`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Recognise CI files as sensitive paths`.

### Task 2: Policy floor and resource matching

**Files:**
- Modify: `permission_policy.go` (`decide`, `InBoundary`), `zsp_engine.go` (`resourceMatchesGrant`),
  `zsp_store.go` (`effectiveZSPResource`), all in `bap-edge/internal/authz`
- Test: `sensitive_paths_test.go`

**Interfaces:**
- `decide`: `fs:sensitive:write` is at least approve with `NoAutoApprove`, whatever the policy or admin toggles
  say; `fs:sensitive:unknown` is deny. Done in code, not in the policy JSON.
- `InBoundary`: a `repofile://` resource without `..` is inside. `resourceMatchesGrant`: `repofile://` compares
  exactly. `effectiveZSPResource` passes it through.

- [ ] **Step 1: Failing tests**

```go
func TestSensitiveFloor(t *testing.T)          // an override policy that allows "fs:*" still needs approval, NoAutoApprove true; unknown is denied
func TestSensitiveResourceIsExact(t *testing.T) // ci.yml grant does not match ci.yml.bak, release.yml, or "workspace://current" grant -> repofile target
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/authz -run Sensitive`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go -C bap-edge test ./internal/authz`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Always ask a person before a sensitive write`.

### Task 3: File edits, approved once

**Files:**
- Modify: `bap-edge/internal/authz/zsp_store.go` (`ResolveZSPActionAndResource`, tool branch)
- Test: `sensitive_paths_test.go`

**Interfaces:**
- Consumes: `SensitiveFile`, `isReadTool`.
- In the tool branch: any tool with a target that is not a read, whose file is sensitive and not
  `nativeProtectedTarget`, returns `SensitiveWriteAction` and the `repofile://` resource. A classifier error
  returns `SensitiveUnknownAction`.

- [ ] **Step 1: Failing tests** (use `batchFixture` and `nativeCall`)

```go
func TestSensitiveEditNeedsAPerson(t *testing.T)   // Write, Edit, MultiEdit, create, delete on ci.yml refused, with and without invocation ID, also after an ordinary 25-use edit grant
func TestSensitiveReadDoesNotAsk(t *testing.T)     // Read, view_file, read_file, show_file, get_file
func TestSensitiveApprovedOnce(t *testing.T)       // a human-approved grant for repofile ci.yml allows one Write of ci.yml, not release.yml
func TestSensitiveLeavesProtectedRefused(t *testing.T) // .github/workflows/CLAUDE.md still ErrNativeUngrantable
func TestSensitiveNotAdminApproved(t *testing.T)   // ApprovedEffectsProvider returns "fs:file:write": IsApprovedToolCall("Write", ci.yml) is false
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/authz -run Sensitive`. Expected: FAIL.
- [ ] **Step 3:** Implement. `bap-edge/cmd` needs no change: `exec.go` and `plugin.go` take the action and resource
  from the resolver.
- [ ] **Step 4:** Run `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Ask before an agent edits a CI file`.

### Task 4: Approve a file for the session

**Files:**
- Create: `bap-edge/internal/authz/file_rules.go`, `file_rules_test.go`
- Modify: `approval_session.go` (`CheckSessionApprovable`), `zsp_engine.go` (the rule checks near line 144),
  `zsp_store.go` (`submitTaskEnvelopeBound`, `VerifyOrConsumeSessionZSPChecks`), `pending_approval.go:264`,
  `bap-edge/cmd/zsp_coach.go:144`

**Interfaces:**
- Produces: `const DelegationFileRule = "session_file_rule"`;
  `SessionApprovableFile(p PendingApproval) (resource string, ok bool)`: no command, one action
  `SensitiveWriteAction`, one `repofile://` resource; `matchFileRule(zspDir, sessionID, resource, workspace string)
  *RememberedRule`; `mintFilePermit(...)`, modelled on `mintToolPermit`.
- Its own check in place of `effectsRememberable`: refuse denied, high-risk and out-of-boundary; allow
  `NoAutoApprove`.
- `VerifyOrConsumeSessionZSPChecks`: when it would refuse a single sensitive check and a live file rule matches,
  mint one permit and verify again. This serves both native paths. Command checks never use a file rule.
- `submitTaskEnvelopeBound` matches the rule again before honouring `DelegationFileRule`, so naming the
  delegation type alone authorizes nothing.
- Approval text: `edit <file> for the rest of this session, without asking again about later changes`.

- [ ] **Step 1: Failing tests**

```go
func TestFileRuleCoversOneFile(t *testing.T)      // two Writes of ci.yml pass; release.yml and ci.yml.bak do not
func TestFileRuleWorksWithoutInvocationID(t *testing.T)
func TestFileRuleEnds(t *testing.T)               // ForgetSessionRules, expiry, another session
func TestFileRuleNeverForCommands(t *testing.T)   // a shell request for the same file is not session approvable
func TestFileRuleTypeAloneIsNotEnough(t *testing.T)
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/authz -run FileRule`. Expected: build failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Approve a CI file once for the session`.

### Task 5: Shell commands the broker can read

**Files:**
- Modify: `bap-edge/internal/authz/zsp_store.go` (`ResolveZSPCommandChecks`)
- Test: `sensitive_paths_test.go`

**Interfaces:**
- Consumes: `SensitiveChecks`, `SensitiveFile`.
- Append sensitive checks on **both** returns for a command: from each node's arguments and each writing redirect.
  The existing checks stay.

- [ ] **Step 1: Failing tests**

```go
func TestSensitiveShellChecks(t *testing.T)  // "echo x > .github/workflows/ci.yml", "sed -i ... CODEOWNERS", "mv .github x" each include fs:sensitive:write; "cat" does not
func TestSensitiveShellHandsOver(t *testing.T) // handoff on: the command is handed over, no pending request
func TestSensitiveShellAsks(t *testing.T)    // handoff off: request names the repofile resource; SessionScope gives no rule
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/authz -run SensitiveShell`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Ask before a command changes a CI file`.

### Task 6: `bapsh`, with the real folder

**Files:**
- Modify: `bap-edge/internal/bapsh/bapsh.go` (call sites of `guardProtectedCommand` and `guardRedirection`, lines
  483 and 799), `powershell_review.go` (lines 70 and 75)
- Test: `bap-edge/internal/bapsh/sensitive_test.go`

**Interfaces:**
- Consumes: `SensitiveChecks`, `SensitiveFile`.
- A sensitive file found with the real folder and expanded arguments that the command's own checks
  (`ResolveZSPCommandChecks`) did not name is refused, naming the file. Files they did name are already covered
  by the existing grant flow. Shadow mode records and allows.

- [ ] **Step 1: Failing tests**

```go
func TestBapshRefusesHiddenSensitiveWrite(t *testing.T) // cd into .github/workflows then redirect; a path held in a variable; the PowerShell equivalent
func TestBapshRunsApprovedSensitiveWrite(t *testing.T)  // approve --once, broker spends the grant, bapsh writes the file
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/bapsh -run Sensitive`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Screen sensitive writes where the shell runs them`.

### Task 7: Hooks and MCP tools

**Files:**
- Create: `bap-edge/cmd/sensitive_cmd.go`, `sensitive_cmd_test.go`; modify the command table that routes
  `policy-setting`
- Modify: `cchook/interceptor.go` (outside-workspace branch, line 3527), `cchook/managed.go` (targets),
  `bap-edge/internal/mcp/server.go` (lines 860 and 992)
- Test: `cchook/sensitive_test.go`, `bap-edge/internal/mcp/sensitive_test.go`

**Interfaces:**
- `bapedge sensitive-path --target <path>` prints `yes` or `no`.
- `cchook` asks it before allowing an outside-workspace write by step-up or trust; `yes`, an error or no answer
  denies.
- `managed.go` joins a relative target to `call.cwd` before passing it.
- `bap_write_file` and `bap_edit_file` refuse a sensitive file and name the client's own edit tool. Audit mode
  records and allows, as for protected assets.

- [ ] **Step 1: Failing tests**

```go
func TestTrustedOutsideFolderStillGuardsCIFiles(t *testing.T)
func TestManagedPatchTargetsUseTheCallFolder(t *testing.T)
func TestHookSendsEveryEditToolTarget(t *testing.T)   // Edit, Write, MultiEdit, NotebookEdit, create, delete reach bapedge with --target
func TestStandaloneApplyPatchIsNeverAllowedBlind(t *testing.T)
func TestMCPWriteRefusesSensitiveFile(t *testing.T)
```

- [ ] **Step 2:** Run `go -C cchook test ./...` and `go -C bap-edge test ./internal/mcp ./cmd -run "Sensitive|MCPWrite"`.
  Expected: FAIL.
- [ ] **Step 3:** Implement. For standalone `apply_patch`, reuse `patchTargets`; a patch that names no file is
  refused.
- [ ] **Step 4:** Run `go -C cchook test ./...` and `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Close the hook and MCP routes to CI files`.

### Task 8: Documentation and a live check

**Files:** `docs/CLI_REFERENCE.md`, `docs/BACKLOG.md`, `docs/jira/2026-12-17-status-layers-audit-tickets.md`

- [ ] **Step 1:** Document the protected paths, the file approval and `sensitive-path`; list the known gaps.
- [ ] **Step 2:** A person builds and installs, then asks the agent to edit a workflow. Expected: an approval
  request naming the file; after `zsp approve`, two edits pass without asking.
- [ ] **Step 3:** Mark NEW-41 item 6 done. Commit: `Document sensitive paths`.

---

## Part 2: company list

### Task 9: Control plane

**Files:**
- Create: `bap-controlplane/internal/policy/sensitive_paths.go`, `sensitive_paths_test.go`
- Modify: `policy/store.go`, `settings.go`, `signer.go`, `internal/api/handlers.go` (`handlePolicySettings`)

**Interfaces:**
- Produces: `Bundle.SensitivePaths []string` (`json:"sensitive_paths,omitempty"`);
  `(*Store).AddSensitivePath(string) error`, `RemoveSensitivePath(string) error`; `ErrSensitivePath`;
  `EncodeSensitivePaths([]string) string` (sorted JSON array, `""` when empty).
- Signed line `sensitive_paths=<json>` directly after `program_exceptions`.
- API: `{"sensitive_path":{"add":"..."}}` or `{"remove":"..."}`, sent on its own and audited. The
  `program_exception` and `danger` branches refuse it too.

- [ ] **Step 1: Failing tests**

```go
func TestSensitivePathRules(t *testing.T)     // refuses "", "/etc/x", "C:/x", "../x", "a/*", the 51st entry
func TestEncodeSensitivePathsGolden(t *testing.T) // `["a/b.py","c/"]`
func TestSensitivePathsAreSignedAndKept(t *testing.T) // version rises, survives reload, empty list leaves the payload as today
```

- [ ] **Step 2:** Run `go -C bap-controlplane test ./internal/policy ./internal/api -run Sensitive`. Expected: build failure.
- [ ] **Step 3:** Implement, following `program_exceptions.go`.
- [ ] **Step 4:** Run `go -C bap-controlplane test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Let an administrator list sensitive paths`.

### Task 10: Edge

**Files:**
- Modify: `bap-edge/internal/policystore/store.go`, `trust.go`, `bap-edge/cmd/policy_settings.go`,
  `bap-edge/internal/authz/sensitive_paths.go`
- Test: `bap-edge/internal/policystore/sensitive_paths_test.go`, `authz/sensitive_paths_test.go`

**Interfaces:**
- `SensitivePaths []string` on `Bundle`, `PolicyState`, `asBundle` and `Accept`; signed as in Task 9.
- `authz.CompanySensitivePaths` is registered from the verified signed state. Enrolled with state that is
  expired or does not verify: it returns an error. Not enrolled: an empty list.

- [ ] **Step 1: Failing tests**

```go
func TestEncodeSensitivePathsGolden(t *testing.T)      // same string as Task 9
func TestLocalSensitivePathEditFailsClosed(t *testing.T)
func TestCompanyPathIsSensitive(t *testing.T)          // file entry and folder entry
func TestUnreadableListDeniesWrites(t *testing.T)      // provider error -> fs:sensitive:unknown, denied
```

- [ ] **Step 2:** Run `go -C bap-edge test ./internal/policystore ./internal/authz -run Sensitive`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go -C bap-edge test ./...`. Expected: `ok`.
- [ ] **Step 5:** Commit: `Enforce the company's sensitive paths`.

### Task 11: Dashboard

**Files:** `bap-controlplane/internal/dashboardui/web/admin.js` and its admin page; the dashboard tests beside them

- [ ] **Step 1:** Failing test: the list renders entries escaped, and add and remove send `sensitive_path`.
- [ ] **Step 2:** Add the card beside program exceptions, with the warning: entries apply to every repository on a
  machine, and every edge must be updated before the first entry.
- [ ] **Step 3:** Run `go -C bap-controlplane test ./internal/dashboardui/...`. Expected: `ok`.
- [ ] **Step 4:** Commit: `Show sensitive paths on the dashboard`.
