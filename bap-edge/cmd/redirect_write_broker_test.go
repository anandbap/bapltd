package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bap-edge/internal/authz"
)

// Through the real broker: a redirected read asks for a write, and one approval lets the retry through.
// Decision-only, so nothing is written.
func TestRedirectAsksForTheWriteAndRunsOnceApproved(t *testing.T) {
	f := newRetryFixture(t)
	if err := os.WriteFile(filepath.Join(f.root, "a.go"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func() (allowed bool, reason string) {
		resp := f.broker(t, "sess-redirect", "--decision-only", "--consume", "--shell", "bapsh", "--shell-hint", "bash", "cat a.go > b.go")
		return resp.Allowed, resp.Reason
	}
	allowed, reason := run()
	if allowed {
		t.Fatal("a redirect ran without any permit")
	}
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected one request to approve: %+v %v (%s)", list, err, reason)
	}
	if !slices.Contains(list[0].Actions, "fs:file:write") {
		t.Fatalf("the person approving is not told about the write: %v", list[0].Actions)
	}
	if _, _, err := authz.DecidePendingApproval(f.zsp, list[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if allowed, reason = run(); !allowed {
		t.Fatalf("approved retry refused: %s", reason)
	}
}
