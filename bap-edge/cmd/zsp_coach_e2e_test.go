package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/authz"
)

// Approval Coach through the agent hook: refused, approved and remembered, then permitted without a
// request until the script changes; a deny then removes the rule.
func TestE2E_ApprovalCoachRemembersAHumanApproval(t *testing.T) {
	zspDir := e2eEnv(t)
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
	script := func(content string) {
		if err := os.WriteFile(filepath.Join(ws, "check.py"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script("print('ok')\n")

	const command = "python check.py"
	run := func(session string) bool {
		return evaluateWithBapedgeTool(session, "claude-code", "PowerShell", command, "").Allowed
	}
	pending := func() []authz.PendingApproval {
		list, err := authz.ListPendingApprovals(zspDir)
		if err != nil {
			t.Fatal(err)
		}
		var out []authz.PendingApproval
		for _, p := range list {
			if p.Status == "pending" {
				out = append(out, p)
			}
		}
		return out
	}

	if run("coach-1") {
		t.Fatal("the script must not run before anyone approved it")
	}
	asked := pending()
	if len(asked) != 1 || asked[0].Command != command || asked[0].Workspace == "" {
		t.Fatalf("the request must name the command and workspace: %+v", asked)
	}
	// The terminal challenge has its own tests; this is what follows a correct code.
	approved, _, err := authz.DecidePendingApproval(zspDir, asked[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := rememberApproval(zspDir, *approved, authz.DefaultRememberTTL); err != nil {
		t.Fatal(err)
	}

	for _, session := range []string{"coach-2", "coach-3"} {
		if !run(session) {
			t.Fatalf("%s: a remembered command must run without asking", session)
		}
	}
	if left := pending(); len(left) != 0 {
		t.Fatalf("no request may be raised for a remembered command: %+v", left)
	}
	if err := RunZSP([]string{"coach"}); err != nil {
		t.Fatal(err)
	}

	script("import os\n")
	if run("coach-4") {
		t.Fatal("a changed script must be asked about again")
	}
	again := pending()
	if len(again) != 1 {
		t.Fatalf("expected one new request, got %+v", again)
	}
	if err := RunZSP([]string{"deny", again[0].ID}); err != nil {
		t.Fatal(err)
	}
	if rules, err := authz.ListRememberedRules(zspDir); err != nil || len(rules) != 0 {
		t.Fatalf("a deny must remove the rule: %+v %v", rules, err)
	}
	script("print('ok')\n")
	if run("coach-5") {
		t.Fatal("after a deny, the original script must be asked about again")
	}

	// What an agent's Bash tool really sends is wrapped in `bapedge exec`. The request, and so the
	// rule, must name the inner command.
	for _, p := range pending() {
		if err := RunZSP([]string{"deny", p.ID}); err != nil {
			t.Fatal(err)
		}
	}
	wrapped := func(session string) bool {
		return evaluateWithBapedgeTool(session, "claude-code", "Bash", `bapedge exec --shell bash "`+command+`"`, "").Allowed
	}
	if wrapped("wrap-1") {
		t.Fatal("the wrapped script must not run before approval")
	}
	asked = pending()
	if len(asked) != 1 || asked[0].Command != command || asked[0].Shell != "bash" {
		t.Fatalf("the request must name the inner command and shell: %+v", asked)
	}
	if approved, _, err = authz.DecidePendingApproval(zspDir, asked[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if err := rememberApproval(zspDir, *approved, authz.DefaultRememberTTL); err != nil {
		t.Fatal(err)
	}
	if !wrapped("wrap-2") || len(pending()) != 0 {
		t.Fatalf("the remembered wrapped command must run without a new request: %+v", pending())
	}
}
