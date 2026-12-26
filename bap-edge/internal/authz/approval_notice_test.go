package authz

import (
	"strings"
	"testing"
)

func TestApprovalNoticeIsThreeLinesWithOneRequestID(t *testing.T) {
	msg := ApprovalNoticeFor(&PendingApproval{ID: "req-1a2b3c4d"}, "Action(s) cli:bash:exec require verified human approval.", "retry once approved.")
	if !IsApprovalNotice(msg) {
		t.Fatalf("not recognised as an approval notice: %q", msg)
	}
	if n := strings.Count(msg, "\n"); n != 2 {
		t.Fatalf("want three lines, got %d: %q", n+1, msg)
	}
	if n := strings.Count(msg, "req-1a2b3c4d"); n != 1 {
		t.Fatalf("want the request ID once, got %d: %q", n, msg)
	}
	for _, want := range []string{"cli:bash:exec", "Do NOT run bapedge zsp authorize", "Run: bapedge zsp approve req-1a2b3c4d"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
}

func TestAgentMessageSaysARefusalOnce(t *testing.T) {
	reason := "ZeroStandingPrivilegeViolation: spiffe://bap.internal/role/claude/session/abc has no permit"
	notice := "HUMAN APPROVAL REQUIRED: x\nRun: bapedge zsp approve req-1\nAGENT: ask."
	if got := AgentMessage(reason, notice); got != notice {
		t.Fatalf("a self-contained notice must stand alone, got %q", got)
	}
	got := AgentMessage(reason, "Try the trusted folder.")
	if strings.Contains(got, "spiffe://") || !strings.Contains(got, "Try the trusted folder.") || !strings.Contains(got, "has no permit") {
		t.Fatalf("got %q", got)
	}
	denied := []PairDecision{{Action: "fs:read", Resource: "r", RuleID: "one"}, {Action: "fs:read", Resource: "r", RuleID: "two"}}
	if got := ActionList(denied); got != "fs:read on r" {
		t.Fatalf("each action once without rules, got %q", got)
	}
}

func TestApprovalNoticeForSessionHintOnlyWhenEligible(t *testing.T) {
	eligible := &PendingApproval{ID: "req-sess1111", Command: "cd bap-edge; go test ./internal/authz"}
	msg := ApprovalNoticeFor(eligible, "Action(s) cli:go:test require verified human approval.", "retry once approved.")
	if !strings.Contains(msg, "add --once") {
		t.Fatalf("expected the session tip for eligible command, got %q", msg)
	}
	if !strings.Contains(msg, "go test in bap-edge") {
		t.Fatalf("expected scope in tip, got %q", msg)
	}

	for _, tc := range []struct {
		name string
		p    *PendingApproval
	}{
		{"git push", &PendingApproval{ID: "req-one11111", Command: "git push origin main"}},
		{"piped command", &PendingApproval{ID: "req-one22222", Command: "Select-String foo | Select-Object Line"}},
		{"native tool", &PendingApproval{ID: "req-one33333", Command: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ApprovalNoticeFor(tc.p, "Action(s) require verified human approval.", "retry once approved.")
			if strings.Contains(got, "rest of this session") {
				t.Errorf("did not expect a session tip for %s, got %q", tc.name, got)
			}
			if !strings.Contains(got, "bapedge zsp approve "+tc.p.ID) {
				t.Errorf("missing base approve command for %s, got %q", tc.name, got)
			}
		})
	}
}
