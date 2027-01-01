package cmd

import (
	"io"
	"os"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

func captureRefusal(t *testing.T, client, reason, suggestion string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	os.Stdout, os.Stderr = w, devNull
	emitPluginDecisionWithSuggestion(client, "PreToolUse", "deny", reason, suggestion, nil)
	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	out, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestEveryClientReadsAnApprovalRefusalOnce(t *testing.T) {
	reason := "ZeroStandingPrivilegeViolation: HumanApprovalRequired: spiffe://bap.internal/role/claude/session/abc"
	notice := authz.ApprovalNoticeFor(&authz.PendingApproval{ID: "req-1a2b3c4d"}, "Action(s) git:push:write require verified human approval.", "retry once approved.")
	for _, client := range []string{"claude-code", "codex", "antigravity", "opencode", "copilot"} {
		out := captureRefusal(t, client, reason, notice)
		if n := strings.Count(out, "req-1a2b3c4d"); n != 1 {
			t.Errorf("%s: request ID appears %d times: %s", client, n, out)
		}
		if strings.Contains(out, "spiffe://") || strings.Contains(out, "additionalContext") {
			t.Errorf("%s: internal detail or a second copy: %s", client, out)
		}
	}
}

// An invariant is still blocked, but the agent reads a handover and its turn goes on.
func TestInvariantRefusalIsHandedToAPerson(t *testing.T) {
	out := captureRefusal(t, "claude-code", "Security Invariant Violation: sensitive credential file", "")
	if !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, "a person needs to run this") ||
		strings.Contains(out, "CEASE") || strings.Contains(out, `"continue":false`) {
		t.Fatalf("got %s", out)
	}
}

// With handoff on (the default) a shell command goes to a person instead of raising a request.
func TestEveryClientReadsAHandoffOnce(t *testing.T) {
	notice := authz.HandOverNotice("git push origin develop")
	for _, client := range []string{"claude-code", "codex", "antigravity", "opencode", "copilot"} {
		out := captureRefusal(t, client, "ZeroStandingPrivilegeViolation: BAP HANDOFF: a person runs git:push:write", notice)
		if n := strings.Count(out, "git push origin develop"); n != 1 || strings.Contains(out, "ZeroStandingPrivilegeViolation") {
			t.Errorf("%s: %s", client, out)
		}
	}
}
