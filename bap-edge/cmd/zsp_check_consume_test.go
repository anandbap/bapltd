package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// The managed hook decides with `check` and lets the client run the command itself, so the
// approval has to be spent by the check. Without --consume, one approval would cover every
// repeat of the command until it expired.
func TestCheckConsumeSpendsAnApprovalForACommand(t *testing.T) {
	f := newRetryFixture(t)
	victim := filepath.Join(f.root, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	const session = "sess-check-consume"
	args := []string{"--decision-only", "--consume", "--shell", "bash", "rm victim.txt"}
	f.approveOnlyRequest(t, f.broker(t, session, args...))
	f.assertRetryAccepted(t, f.broker(t, session, args...))
	if resp := f.broker(t, session, args...); resp.Allowed {
		t.Fatalf("the single use is spent; a second check must be refused: %+v", resp)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a check must not run the command: %v", err)
	}
}
