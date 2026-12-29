package authz

import (
	"errors"
	"testing"

	"bap-layers"
)

// A passkey level holds for the control it is set on, and only for that one.
func TestPasskeyIsAskedForByLevel(t *testing.T) {
	underLayers(t, nil, map[string]layers.Level{layers.ControlGitPush: layers.Passkey})
	const here = "workspace://current"
	if !RequiresPasskey([]string{"git:push"}, []string{here}) {
		t.Fatal("git push is at passkey level")
	}
	if RequiresPasskey([]string{"git:reset:hard"}, []string{here}) {
		t.Fatal("rewriting history is at typed level")
	}

	dir := t.TempDir()
	raise := func(action string) string {
		t.Helper()
		p, err := RaisePendingApproval(dir, PendingApproval{SessionID: "s", ClientType: "test", Mission: "TASK_EXECUTION",
			Goal: action, Actions: []string{action}, Resources: []string{here}, MaxUses: 1, TTLSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	if _, _, err := DecidePendingApproval(dir, raise("git:push"), true); !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("a typed code approved a passkey action: %v", err)
	}
	if _, _, err := DecidePendingApproval(dir, raise("git:reset:hard"), true); err != nil {
		t.Fatalf("a typed code must still approve a typed action: %v", err)
	}
}
