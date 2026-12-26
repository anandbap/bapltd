package authz

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testTool = "mcp__chat__send_message"

// callTool is one connector call. Each id is a new call with its own arguments.
func callTool(dir, ws, session, tool, id string) error {
	_, _, _, err := AuthorizeNativeToolInvocation(dir, session, "test", tool, "", ws, nativeCall(id, "arguments "+id))
	return err
}

func toolRequest(session, ws, tool string) PendingApproval {
	return PendingApproval{ID: "req-test", SessionID: session, ClientType: "test", Status: "approved", Workspace: ws, Goal: tool,
		Actions: []string{"tool:" + tool}, Resources: []string{"workspace://current"}}
}

func approveTool(t *testing.T, dir, ws, session, tool string) *RememberedRule {
	t.Helper()
	rule, err := ApproveForSession(dir, toolRequest(session, ws, tool), time.Hour, "dev")
	if err != nil {
		t.Fatal(err)
	}
	return rule
}

func TestToolApprovalForSessionAllowsOtherArguments(t *testing.T) {
	dir, ws := batchFixture(t)
	if err := callTool(dir, ws, "s1", testTool, "before"); err == nil || errors.Is(err, ErrNativeUngrantable) {
		t.Fatalf("an unapproved connector needs approval, got %v", err)
	}
	approveTool(t, dir, ws, "s1", testTool)
	for _, id := range []string{"a", "b"} {
		if err := callTool(dir, ws, "s1", testTool, id); err != nil {
			t.Fatalf("call %s: %v", id, err)
		}
	}
	if err := callTool(dir, ws, "s1", "mcp__chat__delete_message", "c"); err == nil {
		t.Fatal("the approval covered another tool")
	}
	if err := callTool(dir, ws, "s2", testTool, "d"); err == nil {
		t.Fatal("the approval covered another session")
	}
}

func TestToolApprovalWorksWithoutAToolUseID(t *testing.T) {
	dir, ws := batchFixture(t)
	approveTool(t, dir, ws, "s1", testTool)
	if _, _, _, err := AuthorizeNativeToolInvocation(dir, "s1", "test", testTool, "", ws, NativeToolInvocation{}); err != nil {
		t.Fatal(err)
	}
}

func TestToolRuleExpires(t *testing.T) {
	dir, ws := batchFixture(t)
	rule, err := ApproveForSession(dir, toolRequest("s1", ws, testTool), time.Nanosecond, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if time.Now().Before(rule.ExpiresAt) {
		t.Fatalf("rule should have expired: %v", rule.ExpiresAt)
	}
	if err := callTool(dir, ws, "s1", testTool, "a"); err == nil {
		t.Fatal("an expired rule still allowed the tool")
	}
}

func TestToolRulesAreForgottenWithTheSession(t *testing.T) {
	dir, ws := batchFixture(t)
	approveTool(t, dir, ws, "s1", testTool)
	approveTool(t, dir, ws, "s2", testTool)
	if n, err := ForgetSessionRules(dir, "s1"); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if err := callTool(dir, ws, "s1", testTool, "a"); err == nil {
		t.Fatal("an ended session kept its approval")
	}
	if err := callTool(dir, ws, "s2", testTool, "b"); err != nil {
		t.Fatalf("another session lost its approval: %v", err)
	}
}

func TestParallelToolCallsEachSpendAPermit(t *testing.T) {
	dir, ws := batchFixture(t)
	approveTool(t, dir, ws, "s1", testTool)
	var wg sync.WaitGroup
	for _, id := range []string{"a", "b", "c", "d"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := callTool(dir, ws, "s1", testTool, id); err != nil {
				t.Errorf("call %s: %v", id, err)
			}
		}()
	}
	wg.Wait()
}

func TestToolRuleStopsAtTheSessionPermitCap(t *testing.T) {
	dir, ws := batchFixture(t)
	installPermitCap(t, dir, 3)
	approveTool(t, dir, ws, "s1", testTool)
	var err error
	for i := 0; i < 10 && err == nil; i++ {
		err = callTool(dir, ws, "s1", testTool, strings.Repeat("x", i+1))
	}
	if !errors.Is(err, ErrMintCapExceeded) || !strings.Contains(err.Error(), "cap ") {
		t.Fatalf("want the refusal to name the cap, got %v", err)
	}
}

func TestOnlyNamedToolsCanBeApprovedForASession(t *testing.T) {
	dir, ws := batchFixture(t)
	for _, tool := range []string{"mcp__chat__*", "mcp__chat__send?", "websearch", "bash", "webfetch", "notebookedit", "create", "execute", "local_shell"} {
		if _, err := CheckSessionApprovable(dir, toolRequest("s1", ws, tool)); err == nil {
			t.Errorf("%q must not be approvable for a session", tool)
		}
	}
	if _, err := CheckRememberable(dir, toolRequest("s1", ws, testTool)); err == nil {
		t.Error("a tool request must not be remembered for days")
	}
	scope, err := CheckSessionApprovable(dir, toolRequest("s1", ws, testTool))
	if err != nil || scope != testTool+" with any arguments" {
		t.Errorf("scope=%q err=%v", scope, err)
	}
}

func TestConnectorToolNames(t *testing.T) {
	for name, want := range map[string]bool{
		"mcp__a__b": true, "MCP__A__B": true, "mcp__a_b__c__d": true,
		"mcp__a": false, "mcp____b": false, "Read": false, "bap_status": false,
	} {
		if IsConnectorTool(name) != want {
			t.Errorf("IsConnectorTool(%q) = %v", name, !want)
		}
	}
}

func TestSubagentToolsNeedNoApproval(t *testing.T) {
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	old := ReadExemptProvider
	ReadExemptProvider = nil
	t.Cleanup(func() { ReadExemptProvider = old })
	for _, tool := range []string{"Agent", "Task", "subagent", "runSubagent", "ExitPlanMode"} {
		if !IsHarnessOnlyToolCall(tool, "") {
			t.Errorf("%s must need no approval", tool)
		}
	}
	if IsHarnessOnlyToolCall("mcp__x__agent", "") {
		t.Error("a connector is never harmless by resemblance")
	}
}

// installToolRule signs a policy that adds one rule for testTool to the default policy.
func installToolRule(t *testing.T, dir, tier string) {
	t.Helper()
	raw, err := os.ReadFile("default_permission_policy.json")
	if err != nil {
		t.Fatal(err)
	}
	rule := `"rules": [ {"id": "test-tool", "tier": "` + tier + `", "match": ["tool:` + testTool + `"]},`
	edited := strings.Replace(string(raw), `"rules": [`, rule, 1)
	if edited == string(raw) {
		t.Fatal("the default policy no longer has a rules list")
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallSignedPermissionPolicy(dir, path); err != nil {
		t.Fatal(err)
	}
}

func TestDenyRuleBeatsToolApproval(t *testing.T) {
	dir, ws := batchFixture(t)
	approveTool(t, dir, ws, "s1", testTool)
	installToolRule(t, dir, "deny")
	if err := callTool(dir, ws, "s1", testTool, "a"); !errors.Is(err, ErrActionDenied) {
		t.Fatalf("want a policy denial, got %v", err)
	}
}

func TestAllowRuleNeedsNoToolApproval(t *testing.T) {
	dir, ws := batchFixture(t)
	installToolRule(t, dir, "allow")
	if err := callTool(dir, ws, "s1", testTool, "a"); err != nil {
		t.Fatal(err)
	}
}

// A shorter cap keeps the test quick; the refusal must name it.
func installPermitCap(t *testing.T, dir string, limit int) {
	t.Helper()
	raw, err := os.ReadFile("default_permission_policy.json")
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"max_mints_per_session": 200`, `"max_mints_per_session": `+strconv.Itoa(limit), 1)
	if edited == string(raw) {
		t.Fatal("the default policy no longer sets max_mints_per_session to 200")
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallSignedPermissionPolicy(dir, path); err != nil {
		t.Fatal(err)
	}
}
