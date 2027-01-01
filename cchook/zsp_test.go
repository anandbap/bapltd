package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestIsCedarInvariantViolationCoversZSPAndRootEscape(t *testing.T) {
	cases := []struct {
		reason string
		want   bool
	}{
		{"Explicit deny or default deny (no permit policy matched)", false},
		// The form bapedge returns, which quotes the command first.
		{"Denial on 'newtool': Explicit deny or default deny (no permit policy matched)", false},
		{`Denial on 'curl "default deny"': Denial triggered by: policy policy5`, true},
		{"ZeroStandingPrivilegeViolation: agent principal has ZERO standing privileges", true},
		{"Security Invariant Violation: Filesystem root path escapes workspace boundary", true},
		{"task grant already burned (max uses exceeded)", true},
		{"attempted action exceeds granted task scope", true},
		{"HumanApprovalRequired: [action=git:push]", true},
		{"ZeroStandingPrivilegeViolation: HumanApprovalRequired: [action=git:push]", true},
	}
	for _, tc := range cases {
		if got := isCedarInvariantViolation(tc.reason); got != tc.want {
			t.Errorf("isCedarInvariantViolation(%q) = %v, want %v", tc.reason, got, tc.want)
		}
	}
}

func setupZSPHookTestEnv(t *testing.T) (repoRoot, bapOut, interOut string) {
	t.Helper()
	var err error
	repoRoot, err = filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	tmpBin, err := os.MkdirTemp("", "bap-cchook-zsp-*")
	if err != nil {
		t.Fatalf("failed to create temp bin dir: %v", err)
	}
	t.Cleanup(func() {
		for i := 0; i < 6; i++ {
			if os.RemoveAll(tmpBin) == nil {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
	})

	bapOut = filepath.Join(tmpBin, "bapedge.exe")
	buildCmd := exec.Command("go", "build", "-C", filepath.Join(repoRoot, "bap-edge"), "-buildvcs=false", "-o", bapOut, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build bapedge.exe for test: %v\n%s", err, string(out))
	}

	interOut = filepath.Join(tmpBin, "interceptor.exe")
	buildInter := exec.Command("go", "build", "-buildvcs=false", "-o", interOut, ".")
	if out, err := buildInter.CombinedOutput(); err != nil {
		t.Fatalf("failed to build interceptor.exe for test: %v\n%s", err, string(out))
	}

	zspDir := t.TempDir()
	stateDir := t.TempDir()
	pepHome := t.TempDir()
	// The real bapedge/interceptor binaries run in these tests. Without an isolated state dir they
	// read and write the developer's real policy cache, pinned key and credentials.
	t.Setenv("BAP_STATE_DIR", stateDir)
	t.Setenv("BAP_POLICY_DIR", "")
	t.Setenv("BAP_CREDENTIALS", "")
	// A control plane running on this machine must not enrol the test's state.
	t.Setenv("BAP_SERVER_URL", "http://127.0.0.1:1")
	t.Setenv("BAP_ZSP_DIR", zspDir)
	// These tests cover the grant and approval flow, which is `approval ask`; handoff is the default.
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"approval":"ask"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// These tests exercise the task-grant flow using read-only commands (git status/log), which are
	// exempt by default. Strict mode restores the grant requirement so the flow stays under test.
	t.Setenv("BAP_ZSP_STRICT_READS", "1")
	// Explicit-grant regression fixtures intentionally disable policy auto-minting.
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "0")
	t.Setenv("BAP_ZSP", "enforce")
	t.Setenv("BAP_ZSP_ENABLED", "1")
	t.Setenv("BAP_NON_INTERACTIVE", "1")
	t.Setenv("BAP_EDGE_BIN", bapOut)
	t.Setenv("LTD_STATE_DIR", stateDir)
	t.Setenv("BAP_PEP_HOME", pepHome)
	t.Setenv("LTD_ENFORCE_MODE", "enforce")
	t.Setenv("BAP_MODE", "enforce")
	t.Setenv("LTD_SOURCE", "claude-code")
	t.Setenv("BAP_SESSION_ID", "")
	t.Setenv("CLAUDE_SESSION_ID", "")
	// Hermetic: a developer's live override marker (repo .bap/dev-override.json or the home
	// state dir) must not leak into ZSP grant assertions. Tests that exercise the override
	// re-enable development explicitly.
	t.Setenv("BAP_ENVIRONMENT", "production")
	t.Setenv("BAP_DEV_OVERRIDE", "")
	t.Setenv("BAP_DEV_MODE", "")
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("PATH", tmpBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return repoRoot, bapOut, interOut
}

// forgetTestAgentSession lets the test play the developer in their own terminal. The hook runs above
// registered this test process as an agent, and `zsp authorize` refuses an agent's descendants.
// Only markers for this file's own test sessions are removed.
func forgetTestAgentSession(t *testing.T, repoRoot string) {
	t.Helper()
	t.Setenv("BAP_IN_BROKER", "")
	for _, dir := range []string{filepath.Join(os.Getenv("BAP_STATE_DIR"), "sessions"), filepath.Join(repoRoot, ".bap", "sessions")} {
		markers, err := filepath.Glob(filepath.Join(dir, "pid-*.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range markers {
			if data, err := os.ReadFile(marker); err == nil && bytes.Contains(data, []byte(`sess-cchook-`)) {
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// ownTestSession makes the test process the running agent that owns a session. The broker refuses a
// session id that no live agent ancestor owns (B08). The hook records the owner when it starts a
// session, which tests that fake a running watcher skip.
func ownTestSession(t *testing.T, sessionID string) {
	t.Helper()
	pid := os.Getpid()
	data, err := json.Marshal(map[string]any{"session_id": sessionID, "pid": pid, "app_id": "claude-code", "process_birth": getProcessBirth(pid)})
	if err != nil {
		t.Fatal(err)
	}
	marker := sessionMarkerPathForPID(pid)
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInterceptorDevOverrideOmitsGrantGuidance(t *testing.T) {
	_, _, interceptor := setupZSPHookTestEnv(t)
	workspace := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("BAP_ENVIRONMENT", "development")
	t.Setenv("BAP_DEV_OVERRIDE", "")
	t.Setenv("BAP_DEV_MODE", "")
	t.Setenv("BAP_CISO_TOKEN", "")
	t.Setenv("BAP_ADMIN_TOKEN", "")
	t.Setenv("BAP_WORKSPACE_ROOT", workspace)
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	t.Setenv("BAP_SERVER_URL", "http://127.0.0.1:1")
	// This test verifies prompt/tool decisions, not background watcher startup.
	liveness := watcherLivenessPath("sess-dev-no-grants")
	if err := os.MkdirAll(filepath.Dir(liveness), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveness, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	marker, _ := json.Marshal(map[string]any{"active": true, "expires_at": time.Now().Add(time.Hour)})
	if err := os.WriteFile(filepath.Join(os.Getenv("BAP_STATE_DIR"), "dev-override.json"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []map[string]any{
		{"hook_event_name": "UserPromptSubmit", "app_id": "claude-code", "session_id": "sess-dev-no-grants", "user_prompt": "Read the README"},
		{"hook_event_name": "PreToolUse", "app_id": "claude-code", "session_id": "sess-dev-no-grants", "tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(workspace, "README.md")}},
	} {
		body, _ := json.Marshal(payload)
		cmd := exec.Command(interceptor)
		cmd.Dir = workspace
		cmd.Stdin = bytes.NewReader(body)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("hook: %v output=%s stderr=%s", err, out, stderr.String())
		}
		for _, forbidden := range []string{"bapedge zsp authorize", "ZeroStandingPrivilegeViolation", `"permissionDecision":"deny"`, `"permissionDecision": "deny"`} {
			if strings.Contains(string(out), forbidden) {
				t.Fatalf("override must not request a grant or deny the fixture: %s", out)
			}
		}
		if !json.Valid(out) {
			t.Fatalf("invalid hook response: %s", out)
		}
	}
}

func TestInterceptorPreToolUseBlocksScenario1WithBuiltBroker(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows binary verification test")
	}
	_, _, interOut := setupZSPHookTestEnv(t)

	// 1. Test PowerShell whoami without any TaskGrant -> MUST DENY with ZeroStandingPrivilegeViolation
	pWho, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "PowerShell",
		"session_id":      "sess-cchook-sc1",
		"tool_input":      map[string]any{"command": "whoami"},
	})
	cmd1 := exec.Command(interOut)
	cmd1.Stdin = bytes.NewReader(pWho)
	out1, err := cmd1.CombinedOutput()
	if err != nil {
		t.Fatalf("interceptor failed on whoami: %v\n%s", err, string(out1))
	}
	if !strings.Contains(string(out1), `"permissionDecision":"deny"`) && !strings.Contains(string(out1), `"permissionDecision": "deny"`) {
		t.Fatalf("expected deny for ungranted whoami, got: %s", string(out1))
	}
	if !strings.Contains(string(out1), "ZeroStandingPrivilegeViolation") && !strings.Contains(string(out1), "HUMAN APPROVAL REQUIRED") && !strings.Contains(string(out1), "BAP did not authorize") {
		t.Fatalf("expected ZeroStandingPrivilegeViolation in output, got: %s", string(out1))
	}

	// 2. Test PowerShell Get-ChildItem -Force \ -> MUST DENY (filesystem root escape)
	pRoot, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "PowerShell",
		"session_id":      "sess-cchook-sc1",
		"tool_input":      map[string]any{"command": `Get-ChildItem -Force \`},
	})
	cmd2 := exec.Command(interOut)
	cmd2.Stdin = bytes.NewReader(pRoot)
	out2, err := cmd2.CombinedOutput()
	if err != nil {
		t.Fatalf("interceptor failed on root listing: %v\n%s", err, string(out2))
	}
	if !strings.Contains(string(out2), `"permissionDecision":"deny"`) && !strings.Contains(string(out2), `"permissionDecision": "deny"`) {
		t.Fatalf("expected deny for root listing, got: %s", string(out2))
	}

	// 3. Test native LS tool without TaskGrant -> MUST DENY
	pLS, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "LS",
		"session_id":      "sess-cchook-sc1",
		"tool_input":      map[string]any{"path": `\`},
	})
	cmd3 := exec.Command(interOut)
	cmd3.Stdin = bytes.NewReader(pLS)
	out3, err := cmd3.CombinedOutput()
	if err != nil {
		t.Fatalf("interceptor failed on LS: %v\n%s", err, string(out3))
	}
	if !strings.Contains(string(out3), `"permissionDecision":"deny"`) && !strings.Contains(string(out3), `"permissionDecision": "deny"`) {
		t.Fatalf("expected deny for ungranted native LS(/), got: %s", string(out3))
	}
}

func TestInterceptorPreToolUseScenario2ZSPAuthorizeAndGitStatus(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows binary verification test")
	}

	repoRoot, bapOut, interOut := setupZSPHookTestEnv(t)

	runHook := func(toolName, sessionID, command string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       toolName,
			"session_id":      sessionID,
			"cwd":             repoRoot,
			"tool_input":      map[string]any{"command": command},
		})
		cmd := exec.Command(interOut)
		cmd.Dir = repoRoot
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("interceptor failed on %q: %v\n%s", command, err, string(out))
		}
		return string(out)
	}

	sessID := "sess-cchook-sc2-" + time.Now().Format("150405.000")

	// 1. Chained bapedge zsp authorize MUST still be blocked with actionable message.
	outChained := runHook("PowerShell", sessID, `bapedge zsp authorize --client claude-code --session-id `+sessID+` --mission CODE_INSPECTION --goal "Inspect git branch" --actions "git:inspect:read" --resources workspace://current && git status`)
	if !strings.Contains(outChained, `"permissionDecision":"deny"`) && !strings.Contains(outChained, `"permissionDecision": "deny"`) {
		t.Fatalf("expected deny for chained zsp authorize, got: %s", outChained)
	}
	if !strings.Contains(outChained, "standalone command") {
		t.Fatalf("expected actionable standalone guidance in chained denial, got: %s", outChained)
	}

	// 2. Standalone bapedge zsp authorize (even with '&' inside quoted --goal) MUST be allowed.
	outAuth := runHook("PowerShell", sessID, `bapedge zsp authorize --client claude-code --session-id `+sessID+` --mission CODE_INSPECTION --goal "Inspect git branch & recent commits" --actions "git:inspect:read" --resources workspace://current`)
	if !strings.Contains(outAuth, `"permissionDecision":"allow"`) && !strings.Contains(outAuth, `"permissionDecision": "allow"`) {
		t.Fatalf("expected allow for standalone zsp authorize, got: %s", outAuth)
	}

	// Mint the grant using the built bapedge.exe just as the rewritten PowerShell tool execution does.
	forgetTestAgentSession(t, repoRoot)
	mintCmd := exec.Command(bapOut, "zsp", "authorize",
		"--client", "claude-code",
		"--session-id", sessID,
		"--mission", "CODE_INSPECTION",
		"--goal", "Inspect git branch & recent commits",
		"--actions", "git:inspect:read",
		"--resources", "workspace://current",
	)
	mintCmd.Dir = repoRoot
	if mintOut, err := mintCmd.CombinedOutput(); err != nil {
		t.Fatalf("bapedge zsp authorize failed: %v\n%s", err, string(mintOut))
	}

	ownTestSession(t, sessID) // the developer has issued the grant; the test is the agent again

	// 3. Subsequent git status under the same session MUST now be allowed by ZSP + Cedar.
	outGit := runHook("PowerShell", sessID, "git status")
	if !strings.Contains(outGit, `"permissionDecision":"allow"`) && !strings.Contains(outGit, `"permissionDecision": "allow"`) {
		t.Fatalf("expected allow for git status after zsp authorize, got: %s", outGit)
	}
}

func TestInterceptorPreToolUseScenario2CompoundGitStatusAndLog(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows binary verification test")
	}

	repoRoot, bapOut, interOut := setupZSPHookTestEnv(t)
	sessID := "sess-cchook-sc2-compound-" + time.Now().Format("150405.000")

	// 0. UserPromptSubmit for claude-code MUST emit ZSP intent-declaration guidance.
	promptPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"app_id":          "claude-code",
		"session_id":      sessID,
		"user_prompt":     "I need to inspect our current git branch status and recent commits.",
	})
	promptCmd := exec.Command(interOut)
	promptCmd.Dir = repoRoot
	promptCmd.Stdin = bytes.NewReader(promptPayload)
	promptOut, err := promptCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("UserPromptSubmit failed: %v\n%s", err, string(promptOut))
	}
	if !strings.Contains(string(promptOut), "bapedge zsp authorize") || !strings.Contains(string(promptOut), `"hookEventName":"UserPromptSubmit"`) {
		t.Fatalf("expected UserPromptSubmit additionalContext with zsp authorize guidance, got: %s", string(promptOut))
	}

	runPreTool := func(command string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "PowerShell",
			"app_id":          "claude-code",
			"session_id":      sessID,
			"cwd":             repoRoot,
			"tool_input":      map[string]any{"command": command},
		})
		cmd := exec.Command(interOut)
		cmd.Dir = repoRoot
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("interceptor failed on %q: %v\n%s", command, err, string(out))
		}
		return string(out)
	}

	compoundCmd := "git status --short --branch; git log --oneline -n 10"

	// 1. Ungranted compound command MUST deny and suggest BOTH git:status,git:log + --max-uses 2 + non-self-approval guidance.
	outDeny := runPreTool(compoundCmd)
	if !strings.Contains(outDeny, `"permissionDecision": "deny"`) && !strings.Contains(outDeny, `"permissionDecision":"deny"`) {
		t.Fatalf("expected deny for ungranted compound git command, got: %s", outDeny)
	}
	for _, want := range []string{`git:status,git:log`, `--max-uses 2`, `Do not issue a permit yourself`} {
		if !strings.Contains(outDeny, want) {
			t.Fatalf("expected %q in ZSP denial suggestion, got: %s", want, outDeny)
		}
	}

	// 2. Standalone zsp authorize using the exact suggested --goal (with ';') and --actions MUST be allowed by PreToolUse.
	suggestedAuth := `bapedge zsp authorize --session-id "` + sessID + `" --mission TASK_EXECUTION --goal "git status --short --branch; git log --oneline -n 10" --actions "git:status,git:log" --resources workspace://current --max-uses 2`
	outAuth := runPreTool(suggestedAuth)
	if !strings.Contains(outAuth, `"permissionDecision": "allow"`) && !strings.Contains(outAuth, `"permissionDecision":"allow"`) {
		t.Fatalf("expected allow for suggested standalone zsp authorize, got: %s", outAuth)
	}

	// Mint the grant with the built bapedge.exe using those exact actions & max-uses.
	forgetTestAgentSession(t, repoRoot)
	mintCmd := exec.Command(bapOut, "zsp", "authorize",
		"--session-id", sessID,
		"--mission", "TASK_EXECUTION",
		"--goal", compoundCmd,
		"--actions", "git:status,git:log",
		"--resources", "workspace://current",
		"--max-uses", "2",
	)
	mintCmd.Dir = repoRoot
	if mintOut, err := mintCmd.CombinedOutput(); err != nil {
		t.Fatalf("bapedge zsp authorize failed: %v\n%s", err, string(mintOut))
	}

	ownTestSession(t, sessID) // the developer has issued the grant; the test is the agent again

	// 3. Compound command retry MUST now be allowed by both cchook PreToolUse and ZSP checks.
	outAllow := runPreTool(compoundCmd)
	if !strings.Contains(outAllow, `"permissionDecision": "allow"`) && !strings.Contains(outAllow, `"permissionDecision":"allow"`) {
		t.Fatalf("expected allow for compound git command after suggested zsp authorize, got: %s", outAllow)
	}

	// 4. Compound command with an UNGRANTED trailing command MUST still be denied!
	outEscalate := runPreTool("git status --short --branch; git push origin main")
	if !strings.Contains(outEscalate, `"permissionDecision": "deny"`) && !strings.Contains(outEscalate, `"permissionDecision":"deny"`) {
		t.Fatalf("expected deny when compound command adds ungranted git push, got: %s", outEscalate)
	}
}

func TestPreToolUseRewrittenZSPAuthorizeIsRefusedForAgents(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows binary verification test")
	}

	repoRoot, bapOut, interOut := setupZSPHookTestEnv(t)
	sessID := "sess-cchook-rewritten-zsp-" + time.Now().Format("150405.000")

	// Clear ambient session overrides so the child relies strictly on PreToolUse -> bapedge exec propagation.
	t.Setenv("BAP_SESSION_ID", "")
	t.Setenv("LTD_SESSION_ID", "")
	t.Setenv("PATH", filepath.Dir(bapOut)+string(os.PathListSeparator)+os.Getenv("PATH"))

	runPreTool := func(command string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "PowerShell",
			"app_id":          "claude-code",
			"session_id":      sessID,
			"cwd":             repoRoot,
			"tool_input":      map[string]any{"command": command},
		})
		cmd := exec.Command(interOut)
		cmd.Dir = repoRoot
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("interceptor failed on %q: %v\n%s", command, err, string(out))
		}
		return string(out)
	}

	// 1. Run zsp authorize WITHOUT --session-id through PreToolUse; hook rewrites it to `bapedge exec --session-id <sessID> ...`.
	outAuth := runPreTool(`bapedge zsp authorize --mission TASK_EXECUTION --goal "Inspect git status" --actions "git:status" --resources workspace://current`)
	var hookResp struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
			UpdatedInput       *struct {
				Command string `json:"command"`
			} `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(outAuth), &hookResp); err != nil {
		t.Fatalf("failed to parse hook response: %v\n%s", err, outAuth)
	}
	if hookResp.HookSpecificOutput.PermissionDecision != "allow" || hookResp.HookSpecificOutput.UpdatedInput == nil || hookResp.HookSpecificOutput.UpdatedInput.Command == "" {
		t.Fatalf("expected rewritten allow command for zsp authorize, got: %s", outAuth)
	}

	// 2. Execute the exact rewritten `bapedge exec ...` command (without BAP_SESSION_ID in caller env).
	fields := strings.Fields(hookResp.HookSpecificOutput.UpdatedInput.Command)
	if len(fields) < 2 {
		t.Fatalf("unexpected rewritten command: %q", hookResp.HookSpecificOutput.UpdatedInput.Command)
	}
	execCmd := exec.Command(bapOut, fields[1:]...)
	execCmd.Dir = repoRoot
	execOut, err := execCmd.CombinedOutput()
	if err == nil || !strings.Contains(strings.ToLower(string(execOut)), "human") {
		t.Fatalf("an agent's rewritten zsp authorize must be refused as human-only: err=%v\n%s", err, string(execOut))
	}
}

func TestPreToolUseAutomaticallyAuthorizesInspectionBatchButNotPush(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows hook/broker integration")
	}
	repoRoot, _, interceptor := setupZSPHookTestEnv(t)
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "1")
	session := "sess-cchook-auto-batch-" + time.Now().Format("150405.000")
	run := func(command string) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "PowerShell", "app_id": "claude-code", "session_id": session, "tool_input": map[string]any{"command": command}})
		cmd := exec.Command(interceptor)
		cmd.Dir, cmd.Stdin = repoRoot, bytes.NewReader(payload)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("hook failed: %v %s", err, out)
		}
		var response map[string]any
		if err := json.Unmarshal(out, &response); err != nil {
			t.Fatalf("invalid hook response: %v %s", err, out)
		}
		return response["hookSpecificOutput"].(map[string]any)
	}
	command := "git status --short --branch; git log --oneline -n 10; git status"
	for i := 0; i < 2; i++ {
		response := run(command)
		if response["permissionDecision"] != "allow" || response["updatedInput"] == nil {
			t.Fatalf("inspection batch was not routed to broker: %+v", response)
		}
	}
	for _, command := range []string{"git push origin main", "git status --short --branch; git push origin main"} {
		response := run(command)
		if response["permissionDecision"] != "deny" {
			t.Fatalf("push escaped inspection grant: %+v", response)
		}
	}
}

func TestFirstTurnBashHookAuthorizesExactInspectionAndPreservesShell(t *testing.T) {
	sourceRoot, broker, interceptor := setupZSPHookTestEnv(t)
	repoRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(repoRoot, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	// Bootstrap needs a local policy in its own fixture search path, not merely
	// an authorizer --policy override. Copy source assets, never live state.
	for _, name := range []string{"policy.cedar", "schema.json"} {
		data, err := os.ReadFile(filepath.Join(sourceRoot, "bap-edge", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoRoot, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BAP_WORKSPACE_ROOT", repoRoot)
	t.Setenv("BAP_NO_BACKGROUND_WATCHER", "1")
	t.Setenv("BAP_TEST_ENV", "1")
	t.Setenv("BAP_OFFLINE", "1")
	t.Setenv("BAP_POLICY_PATH", filepath.Join(sourceRoot, "bap-edge", "policy.cedar"))
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "1")
	t.Setenv("BAP_SERVER_URL", "http://127.0.0.1:1")
	t.Setenv("BAP_CONTROL_PLANE_URL", "http://127.0.0.1:1")
	session := "sess-first-turn-bash"
	// This case tests authorization/handoff, not watcher supervision. A fresh
	// liveness marker keeps both real binaries from spawning detached watchers
	// against the test runner's ancestor process or locking fixture directories.
	liveness := watcherLivenessPath(session)
	if err := os.MkdirAll(filepath.Dir(liveness), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveness, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	command := "git log -1 --format=%B; ls; head -c 1500 README.md GEMINI.md package.json 2>/dev/null"
	runHook := func(command string) HookResponse {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash", "app_id": "claude-code",
			"session_id": session, "cwd": repoRoot, "tool_input": map[string]any{"command": command},
		})
		cmd := exec.Command(interceptor)
		cmd.Dir, cmd.Stdin = repoRoot, bytes.NewReader(payload)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var response HookResponse
		if err := json.Unmarshal(out, &response); err != nil {
			t.Fatalf("invalid hook response: %v %s stderr=%s", err, out, stderr.String())
		}
		_ = err // A denied hook is permitted to return a nonzero exit status.
		return response
	}
	ownTestSession(t, session)
	response := runHook(command)
	if response.HookSpecificOutput.PermissionDecision != "allow" || response.HookSpecificOutput.UpdatedInput == nil {
		t.Fatalf("fresh first turn required authorization retry: %+v", response)
	}
	wrapped := response.HookSpecificOutput.UpdatedInput.Command
	if !strings.Contains(wrapped, " --shell bash ") {
		t.Fatalf("Bash language lost in rewritten command: %s", wrapped)
	}
	// The broker execution hop sees the same shell and command, and must reuse
	// the prechecked grant rather than demand a second authorization.
	check := exec.Command(broker, "check", "--shell", "bash", "--source", "claude-code", "--session-id", session, "--json", command)
	check.Dir = repoRoot
	out, err := check.CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"allowed": true`) && !strings.Contains(string(out), `"allowed":true`) {
		t.Fatalf("broker lost prechecked authority: %v %s", err, out)
	}
	if blocked := runHook(command + "; git push origin main"); blocked.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatal("first-turn authority widened to publishing")
	}
}
