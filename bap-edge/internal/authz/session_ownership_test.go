package authz

import (
	"errors"
	"testing"
)

// Every path that spends a session's permissions goes through VerifyOrConsumeSessionZSPChecks, so
// the ownership question is asked there and nowhere else needs to remember to ask it.
func TestSpendingAnotherSessionsPermissionsIsRefusedBeforeAnythingIsRead(t *testing.T) {
	prev := SessionOwnership
	t.Cleanup(func() { SessionOwnership = prev })

	asked := ""
	SessionOwnership = func(id string) error { asked = id; return errors.New("not yours") }

	_, _, _, err := VerifyOrConsumeSessionZSPChecks(t.TempDir(), "sess-A", "claude-code",
		[]ZSPActionCheck{{Action: "exec", CanonicalResource: "workspace://current"}}, "ls", t.TempDir(), true, nil)
	if !errors.Is(err, ErrSessionNotOwned) {
		t.Fatalf("want ErrSessionNotOwned, got %v", err)
	}
	if asked != "sess-A" {
		t.Fatalf("the check was asked about %q", asked)
	}
}

// A check that burns nothing (a decision-only look) is not spending; the human's own tools use it.
func TestLookingWithoutSpendingDoesNotAskWhoOwnsTheSession(t *testing.T) {
	prev := SessionOwnership
	t.Cleanup(func() { SessionOwnership = prev })
	called := false
	SessionOwnership = func(string) error { called = true; return errors.New("not yours") }

	_, _, _, err := VerifyOrConsumeSessionZSPChecks(t.TempDir(), "sess-A", "claude-code",
		[]ZSPActionCheck{{Action: "exec", CanonicalResource: "workspace://current"}}, "ls", t.TempDir(), false, nil)
	if called {
		t.Fatal("a non-consuming check asked about ownership")
	}
	if errors.Is(err, ErrSessionNotOwned) {
		t.Fatalf("a non-consuming check was refused as not owned: %v", err)
	}
}

func TestWithoutACommandLayerNothingIsAsked(t *testing.T) {
	prev := SessionOwnership
	t.Cleanup(func() { SessionOwnership = prev })
	SessionOwnership = nil
	_, _, _, err := VerifyOrConsumeSessionZSPChecks(t.TempDir(), "sess-A", "claude-code",
		[]ZSPActionCheck{{Action: "exec", CanonicalResource: "workspace://current"}}, "ls", t.TempDir(), true, nil)
	if errors.Is(err, ErrSessionNotOwned) {
		t.Fatal("refused as not owned with no check installed")
	}
}
