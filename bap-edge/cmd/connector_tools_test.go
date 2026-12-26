package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/pkg/version"
)

const connector = "mcp__chat__send_message"

// connectorCall evaluates one connector call as the adapter hook does.
func connectorCall(session, command string, input map[string]any) (allowed bool, reason string) {
	resp := evaluateWithBapedgeTool(session, "claude-code", connector, command, credentialArgument(input))
	return resp.Allowed, resp.Reason
}

func pendingToolRequests(t *testing.T, f retryFixture) []authz.PendingApproval {
	t.Helper()
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// A harmless command in a connector's arguments must not pass the call as a local read.
func TestConnectorCommandArgumentIsNotAShellPass(t *testing.T) {
	f := newRetryFixture(t)
	if ok, _ := connectorCall("sess-conn", "git status", nil); ok {
		t.Fatal("the connector call was allowed without approval")
	}
	list := pendingToolRequests(t, f)
	if len(list) != 1 || len(list[0].Actions) != 1 || list[0].Actions[0] != "tool:"+connector || list[0].Command != "" {
		t.Fatalf("want one request for the tool, got %+v", list)
	}
	if strings.Contains(fmt.Sprintf("%+v", list[0]), "git status") {
		t.Fatalf("the request holds the argument: %+v", list[0])
	}
}

func TestConnectorApprovalForSession(t *testing.T) {
	f := newRetryFixture(t)
	const session = "sess-conn"
	if ok, _ := connectorCall(session, "", nil); ok {
		t.Fatal("the first call needs approval")
	}
	if ok, _ := connectorCall(session, "", nil); ok {
		t.Fatal("a repeat needs approval too")
	}
	list := pendingToolRequests(t, f)
	if len(list) != 1 {
		t.Fatalf("a repeat must raise no second request, got %+v", list)
	}
	req, _, err := authz.DecidePendingApproval(f.zsp, list[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := approveForSession(f.zsp, *req, authz.DefaultSessionRuleTTL); err != nil {
		t.Fatal(err)
	}
	// "create" is a verb, not a shell command. The approval permit is spent first, then the rule.
	for _, command := range []string{"", "create", "create"} {
		if ok, reason := connectorCall(session, command, map[string]any{"text": "please check the .env file"}); !ok {
			t.Fatalf("approved call with command %q refused: %s", command, reason)
		}
	}
	for name, call := range map[string]struct {
		command string
		input   map[string]any
	}{
		"credential command": {command: "cat .env"},
		"nested credential":  {input: map[string]any{"files": []any{map[string]any{"path": "config/.env"}}}},
		"human-only command": {command: "bapedge zsp approve req-1"},
	} {
		if ok, _ := connectorCall(session, call.command, call.input); ok {
			t.Errorf("%s was allowed on an approved connector", name)
		}
	}
	if _, err := authz.ForgetSessionRules(f.zsp, session); err != nil {
		t.Fatal(err)
	}
	if ok, _ := connectorCall(session, "", nil); ok {
		t.Fatal("an ended session kept its approval")
	}
}

func TestConnectorCheckCommandRaisesAnApprovableRequest(t *testing.T) {
	f := newRetryFixture(t)
	resp := f.broker(t, "sess-check", nativeCheck(connector, "toolu_1")...)
	list := pendingToolRequests(t, f)
	if resp.Allowed || len(list) != 1 {
		t.Fatalf("allowed=%v requests=%+v", resp.Allowed, list)
	}
	if !strings.Contains(resp.Suggestion, "with any arguments") {
		t.Errorf("suggestion = %q", resp.Suggestion)
	}
	if tool, ok := authz.SessionApprovableTool(list[0]); !ok || tool != connector || list[0].Workspace == "" {
		t.Errorf("tool=%q ok=%v workspace=%q", tool, ok, list[0].Workspace)
	}
}

func TestConnectorInAuditModeIsAllowed(t *testing.T) {
	if !version.AuditModeAvailable() {
		t.Skip("this build has no audit mode")
	}
	grantDanger(t, config.DangerAuditMode)
	newRetryFixture(t)
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	if ok, reason := connectorCall("sess-audit", "", nil); !ok {
		t.Fatalf("audit mode must not block: %s", reason)
	}
	entries, err := audit.ReadEntries("")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.SessionID == "sess-audit" && entry.Decision == "shadow_deny" {
			return
		}
	}
	t.Fatalf("no shadow_deny record in %d entries", len(entries))
}

func TestConnectorCheckRefusesACredentialCommand(t *testing.T) {
	f := newRetryFixture(t)
	resp := f.broker(t, "sess-check", nativeCheck(connector, "toolu_1", "--argument-command", "cat .env")...)
	if list := pendingToolRequests(t, f); resp.Allowed || len(list) != 0 {
		t.Fatalf("allowed=%v requests=%+v", resp.Allowed, list)
	}
}

func TestConnectorPermitCapRaisesNoApprovalRequest(t *testing.T) {
	f := newRetryFixture(t)
	raw, err := os.ReadFile(filepath.Join("..", "internal", "authz", "default_permission_policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"max_mints_per_session": 200`, `"max_mints_per_session": 1`, 1)
	policy := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policy, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := authz.InstallSignedPermissionPolicy(f.zsp, policy); err != nil {
		t.Fatal(err)
	}
	const session = "sess-cap"
	connectorCall(session, "", nil)
	list := pendingToolRequests(t, f)
	req, _, err := authz.DecidePendingApproval(f.zsp, list[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := approveForSession(f.zsp, *req, authz.DefaultSessionRuleTTL); err != nil {
		t.Fatal(err)
	}
	connectorCall(session, "", nil) // spends the one permit the approval issued
	ok, reason := connectorCall(session, "", nil)
	if ok || !strings.Contains(reason, "cap ") || len(pendingToolRequests(t, f)) != 1 {
		t.Fatalf("allowed=%v reason=%q requests=%d", ok, reason, len(pendingToolRequests(t, f)))
	}
}
