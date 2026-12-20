package authz

import (
	"strings"
	"testing"
)

func TestApprovalNoticeLeadsWithRequestIDAndCommand(t *testing.T) {
	msg := ApprovalNotice("req-1a2b3c4d", "Action(s) cli:bash:exec require verified human approval.", "retry once approved.")
	first := strings.SplitN(msg, "\n", 2)[0]
	if !strings.Contains(first, "req-1a2b3c4d") || !strings.Contains(first, "bapedge zsp approve req-1a2b3c4d") {
		t.Fatalf("first line must carry the request ID and the approve command, got %q", first)
	}
	if len(first) > 120 {
		t.Fatalf("first line should stay short, got %d chars", len(first))
	}
	for _, want := range []string{"Pending Request ID: req-1a2b3c4d", "cli:bash:exec", "Do NOT run bapedge zsp authorize", "bapedge zsp approve req-1a2b3c4d --once"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
}

func TestApprovalNoticeForSessionHintOnlyWhenEligible(t *testing.T) {
	eligible := &PendingApproval{ID: "req-sess1111", Command: "cd bap-edge; go test ./internal/authz"}
	msg := ApprovalNoticeFor(eligible, "Action(s) cli:go:test require verified human approval.", "retry once approved.")
	if !strings.Contains(msg, "bapedge zsp approve req-sess1111 --once") {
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
