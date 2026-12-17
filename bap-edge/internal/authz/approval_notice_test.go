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
	for _, want := range []string{"Pending Request ID: req-1a2b3c4d", "cli:bash:exec", "Do NOT run bapedge zsp authorize", "bapedge zsp approve req-1a2b3c4d --session"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
}
