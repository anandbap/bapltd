package cmd

import (
	"testing"

	"bap-edge/internal/authz"
)

func TestApprovalsAreCountedPerSession(t *testing.T) {
	got := countApprovals([]authz.PendingApproval{
		{SessionID: "a", Status: "approved"}, {SessionID: "a", Status: "denied"},
		{SessionID: "a", Status: "pending"}, {SessionID: "b", Status: "approved"},
	})
	if len(got) != 2 {
		t.Fatalf("sessions: %+v", got)
	}
	for _, c := range got {
		if c.Session == "a" && (c.Asked != 3 || c.Approved != 1 || c.Denied != 1 || c.Unanswered != 1) {
			t.Fatalf("session a: %+v", c)
		}
	}
}
