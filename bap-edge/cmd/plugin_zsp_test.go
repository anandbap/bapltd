package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

func TestPluginAllowsBrokerWrappedZSPAndCommandsButBlocksTampering(t *testing.T) {
	zspDir := t.TempDir()
	t.Setenv("BAP_ZSP_DIR", zspDir)
	t.Setenv("BAP_ZSP", "enforce")
	t.Setenv("BAP_MODE", "enforce")
	// This test exercises the task-grant flow with read-only git commands, which are exempt by
	// default (local reads need no grant). Strict mode restores the grant requirement.
	t.Setenv("BAP_ZSP_STRICT_READS", "1")
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "0")

	sessID := "sess-plugin-zsp-1"

	// 1. An agent may not issue its own permit, standalone or broker-wrapped.
	zspCmd := `bapedge zsp authorize --session-id "` + sessID + `" --mission CODE_INSPECTION --goal "git status --short; git log -n 10" --actions "git:status,git:log" --resources workspace://current --max-uses 2`
	b64ZSP := base64.StdEncoding.EncodeToString([]byte(zspCmd))
	wrappedZSP := `bapedge exec --shell powershell --source claude-code --session-id ` + sessID + ` --cmd-b64 ` + b64ZSP + ` --caller-binary "C:\Program Files\PowerShell\7\pwsh.exe"`
	for _, cmd := range []string{zspCmd, wrappedZSP} {
		if resp := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", cmd, ""); resp.Allowed {
			t.Fatalf("agent must not run zsp authorize: %q", cmd)
		}
	}

	// 2. A read-only control command stays allowed, broker-wrapped with a spaced --caller-binary.
	wrappedStatus := `bapedge exec --shell powershell --source claude-code --session-id ` + sessID + ` --cmd-b64 ` + base64.StdEncoding.EncodeToString([]byte(`bapedge zsp status`)) + ` --caller-binary "C:\Program Files\PowerShell\7\pwsh.exe"`
	if resp := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", wrappedStatus, ""); !resp.Allowed {
		t.Fatalf("expected broker-wrapped zsp status to be allowed, got reason=%q", resp.Reason)
	}

	// 3. Ungranted git command denies with ZSP suggestion (NOT false tamper) and allows retry.
	respDeny := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", "git status --short; git log -n 10", "")
	if respDeny.Allowed {
		t.Fatal("expected ungranted git command to be denied")
	}
	if !strings.Contains(respDeny.Reason, "ZeroStandingPrivilegeViolation") || !strings.Contains(respDeny.Suggestion, "git:status,git:log") {
		t.Fatalf("unexpected ZSP denial: reason=%q suggestion=%q", respDeny.Reason, respDeny.Suggestion)
	}

	// 4. Mint grant, then verify broker-wrapped git command is allowed.
	if _, _, err := authz.SubmitTaskEnvelope(zspDir, sessID, "claude-code", "CODE_INSPECTION", "inspect", "inspect git", []string{"git:status", "git:log"}, []string{"workspace://current"}, "", 2, 0); err != nil {
		t.Fatalf("SubmitTaskEnvelope failed: %v", err)
	}
	b64Git := base64.StdEncoding.EncodeToString([]byte("git status --short; git log -n 10"))
	wrappedGit := `bapedge exec --shell powershell --source claude-code --session-id ` + sessID + ` --cmd-b64 ` + b64Git
	if resp := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", wrappedGit, ""); !resp.Allowed {
		t.Fatalf("expected broker-wrapped git command to be allowed after grant, got reason=%q", resp.Reason)
	}

	// 5. Real tampering and forged/chained wrappers must still be blocked.
	for _, blocked := range []struct {
		cmd  string
		path string
		tool string
	}{
		{cmd: `rm -f policy.cedar`, tool: "PowerShell"},
		{cmd: `echo "pwn" > interceptor.exe`, tool: "PowerShell"},
		{cmd: wrappedZSP + ` && whoami`, tool: "PowerShell"},
		{cmd: `bapedge exec --source claude-code --session-id wrong-session --cmd-b64 ` + b64ZSP, tool: "PowerShell"},
		{path: `policy.cedar`, tool: "Write"},
	} {
		if resp := evaluateWithBapedgeTool(sessID, "claude-code", blocked.tool, blocked.cmd, blocked.path); resp.Allowed {
			t.Fatalf("expected tampering/forged command to be blocked: %+v", blocked)
		}
	}

	// 6. Emit decision for ZSP must keep continue=true with actionable suggestion.
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	emitPluginDecisionWithSuggestion("claude-code", "PreToolUse", "deny", respDeny.Reason, respDeny.Suggestion, nil)
	_ = w.Close()
	os.Stdout = origStdout
	outBytes, _ := io.ReadAll(r)

	var parsed struct {
		Continue           bool `json:"continue"`
		HookSpecificOutput struct {
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(outBytes, &parsed); err != nil {
		t.Fatalf("invalid JSON emitted by plugin decision: %v (%s)", err, string(outBytes))
	}
	if !parsed.Continue || !strings.Contains(parsed.HookSpecificOutput.AdditionalContext, "git:status,git:log") {
		t.Fatalf("expected continue=true and ZSP suggestion in additionalContext, got: %s", string(outBytes))
	}

	// 7. Leading PowerShell call operator `& "C:\Program Files\BAP\bapedge.exe"` must also unwrap cleanly.
	psZSP := `& "C:\Program Files\BAP\bapedge.exe" zsp status`
	if resp := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", psZSP, ""); !resp.Allowed {
		t.Fatalf("expected PowerShell call-operator ZSP command to be allowed, got reason=%q", resp.Reason)
	}
	psWrappedGit := `& "C:\Program Files\BAP\bapedge.exe" exec --shell powershell --source claude-code --session-id ` + sessID + ` --cmd-b64 ` + b64Git
	if resp := evaluateWithBapedgeTool(sessID, "claude-code", "PowerShell", psWrappedGit, ""); !resp.Allowed {
		t.Fatalf("expected PowerShell call-operator broker-wrapped git command to be allowed, got reason=%q", resp.Reason)
	}
}

func TestSyncBinaryAndStandaloneHookDetection(t *testing.T) {
	tmp := t.TempDir()
	fresh := filepath.Join(tmp, "bapedge.exe")
	stale := filepath.Join(tmp, "plugins", "claude", "scripts", "bap-hook-adapter.exe")
	if err := os.MkdirAll(filepath.Dir(stale), 0755); err != nil {
		t.Fatal(err)
	}
	wantBytes := []byte("MZ-NEW-BAPEDGE-BYTES")
	if err := os.WriteFile(fresh, wantBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("MZ-OLD-STALE-BYTES"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := syncBinaryIfChanged(fresh, stale); err != nil {
		t.Fatalf("syncBinaryIfChanged failed: %v", err)
	}
	got, err := os.ReadFile(stale)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantBytes) {
		t.Fatalf("expected stale adapter binary to be overwritten with fresh bytes, got %q", string(got))
	}

	if runtime.GOOS == "windows" {
		ws := filepath.Join(tmp, "ws")
		if hasStandaloneClaudeBAPHook(ws) {
			// Skip assertion if real host ~/.claude/settings.json configures BAP hook
			_ = ws
		}
		claudeDir := filepath.Join(ws, ".claude")
		_ = os.MkdirAll(claudeDir, 0755)
		_ = os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"interceptor.exe"}]}]}}`), 0644)
		if !hasStandaloneClaudeBAPHook(ws) {
			t.Fatal("expected hasStandaloneClaudeBAPHook to detect workspace .claude/settings.json interceptor hook")
		}
	}
}

// A quoting mistake is refused without ending the turn; repeating it still does.
func TestUnreadableWrapperDoesNotHaltAtOnce(t *testing.T) {
	t.Setenv("BAP_ZSP_DIR", t.TempDir())
	command := `bapedge exec --shell bash "echo $(id)"`
	resp := evaluatePluginToolCall(false, "s", "claude-code", "Bash", command, "")
	if resp.Allowed || resp.Halt || strings.Contains(resp.Reason, "Security Invariant Violation") {
		t.Fatalf("first refusal: %+v", resp)
	}
	nested := evaluatePluginToolCall(false, "s", "claude-code", "Bash", `bapedge exec --shell bash "bapedge exec ls"`, "")
	if nested.Allowed || !strings.Contains(nested.Reason, "Security Invariant Violation") {
		t.Fatalf("nested execution must stay a violation: %+v", nested)
	}
	for i := 1; i < authz.DenialHaltAfter; i++ {
		resp = evaluatePluginToolCall(false, "s", "claude-code", "Bash", command, "")
	}
	if !resp.Halt {
		t.Fatalf("repeated refusal must halt: %+v", resp)
	}
}

// Agents never request permits, in either grant mode, and the same goes for changing pins.
func TestZSPAuthorizeAndPinChangesAreForHumans(t *testing.T) {
	t.Setenv("BAP_ZSP_DIR", t.TempDir())
	t.Setenv("BAP_IN_BROKER", "1")
	for _, auto := range []string{"1", "0"} {
		t.Setenv("BAP_ZSP_AUTO_GRANTS", auto)
		err := RunZSP([]string{"authorize", "--session-id", "s", "--actions", "git:status"})
		if err == nil || !strings.Contains(err.Error(), "for humans") {
			t.Fatalf("authorize inside a broker (auto=%s) was not refused with guidance: %v", auto, err)
		}
	}
	for _, sub := range []string{"add", "update", "scan", "unpin", "clear", "reset"} {
		if err := RunPin([]string{sub}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
			t.Errorf("pin %s from an agent must be refused, got %v", sub, err)
		}
		if _, ok := humanOnlyBAPCommand("bapedge pin " + sub + " --all"); !ok {
			t.Errorf("hook must treat pin %s as human-only", sub)
		}
	}
	for _, c := range []string{"bapedge pin list", "bapedge pin verify", "bapedge zsp status"} {
		if _, ok := humanOnlyBAPCommand(c); ok {
			t.Errorf("%q must stay available to agents", c)
		}
	}
}

func TestRunZSPValidationDefaultMaxUsesAndAncestorPIDSession(t *testing.T) {
	zspDir := t.TempDir()
	t.Setenv("BAP_ZSP_DIR", zspDir)
	// `zsp authorize` is a human command: run as one, whatever broker this test process was started in.
	t.Setenv("BAP_IN_BROKER", "")

	// 1. Space-separated action must fail fast with canonical colon syntax hint.
	err := RunZSP([]string{
		"authorize",
		"--session-id", "sess-bad-zsp",
		"--mission", "CODE_INSPECTION",
		"--goal", "inspect git",
		"--actions", "git status,git log",
		"--resources", "workspace://current",
	})
	if err == nil || !strings.Contains(err.Error(), "git:status") {
		t.Fatalf("expected RunZSP authorize to reject \"git status\" and suggest \"git:status\", got: %v", err)
	}

	// 2. Omitting --max-uses with 3 canonical actions defaults MaxUses to 3 for parallel execution.
	if err := RunZSP([]string{
		"authorize",
		"--session-id", "sess-multi-zsp",
		"--mission", "CODE_INSPECTION",
		"--goal", "inspect git status, log, branch",
		"--actions", "git:status,git:log,git:branch",
		"--resources", "workspace://current",
	}); err != nil {
		t.Fatalf("RunZSP authorize multi-action failed: %v", err)
	}
	rep, err := authz.ListSessionZSPStatus(zspDir, "sess-multi-zsp", "claude-code")
	if err != nil {
		t.Fatalf("ListSessionZSPStatus failed: %v", err)
	}
	if len(rep.ActiveGrants) != 1 || rep.ActiveGrants[0].MaxUses != 3 || rep.ActiveGrants[0].RemainingUses != 3 {
		t.Fatalf("expected multi-action authorize without --max-uses to mint MaxUses=3, got: %+v", rep.ActiveGrants)
	}

	// 3. Ancestor PID walk resolves the agent session ID across subshell boundaries.
	// The ancestor is this test process: a marker only counts while its process is running.
	useTempStateDir(t)
	ancestor := os.Getpid()
	writeTestSessionRecord(t, sessionPIDMarkerPath(ancestor), ancestor, processBirth(ancestor))

	processes := []agentProcess{
		{PID: ancestor, ParentPID: 0},
		{PID: 999999902, ParentPID: ancestor},
		{PID: 999999903, ParentPID: 999999902},
	}
	pids := collectAncestorPIDs(999999903, processes)
	if got := resolveSessionIDFromPIDMarkers(pids...); got != "sess-recorded" {
		t.Fatalf("expected ancestor PID marker to resolve \"sess-recorded\", got %q (pids=%v)", got, pids)
	}
}

func TestPluginAutoMintsGrantForEligibleGitStaging(t *testing.T) {
	zspDir := t.TempDir()
	t.Setenv("BAP_ZSP_DIR", zspDir)
	t.Setenv("BAP_ZSP", "enforce")
	t.Setenv("BAP_MODE", "enforce")
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "1")

	sessID := "sess-plugin-automint-1"

	// Calling git add GEMINI.md in a session without prior manual grant must auto-mint and succeed.
	resp := evaluateWithBapedgeTool(sessID, "claude-code", "Bash", "git add GEMINI.md", "")
	if !resp.Allowed {
		t.Fatalf("expected git add GEMINI.md to be auto-authorized, got reason=%q, suggestion=%q", resp.Reason, resp.Suggestion)
	}
	if resp.Receipt == nil || resp.Receipt.GrantID == "" {
		t.Fatalf("expected non-empty GrantID in execution receipt, got %+v", resp.Receipt)
	}
	if !strings.HasPrefix(resp.Receipt.GrantID, "grant-") {
		t.Fatalf("expected grant ID to start with 'grant-', got %q", resp.Receipt.GrantID)
	}
}
