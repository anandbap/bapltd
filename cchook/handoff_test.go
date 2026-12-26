package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionContextFollowsTheApprovalSetting(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("BAP_STATE_DIR", filepath.Join(home, "state"))
	original := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = original })
	context := func() string {
		return claudeZSPHookResponse("SessionStart", "s").HookSpecificOutput.AdditionalContext
	}

	if !strings.Contains(context(), handOverGuidance) {
		t.Fatal("handoff is the default but the agent is not told")
	}
	if err := os.MkdirAll(filepath.Join(home, ".bap"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".bap", "config.json"), []byte(`{"approval":"ask"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(context(), handOverGuidance) {
		t.Fatal("ask mode still announces handoff")
	}
}
