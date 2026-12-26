package main

import "testing"

func TestRefusalIsSaidOnce(t *testing.T) {
	notice := "HUMAN APPROVAL REQUIRED: x\nRun: bapedge zsp approve req-1\nAGENT: ask."
	if got := agentMessage("long reason", notice); got != notice {
		t.Fatalf("got %q", got)
	}
	if got := agentMessage("reason", "try this"); got != "reason\ntry this" {
		t.Fatalf("got %q", got)
	}
}

func TestHookGuidanceIsAddedOncePerSession(t *testing.T) {
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	for i, want := range []bool{true, false} {
		if got := guidanceDue("UserPromptSubmit", "s", "a"); got != want {
			t.Fatalf("prompt %d: got %v", i, got)
		}
	}
	if !guidanceDue("SessionStart", "s", "a") {
		t.Fatal("a session start must add it again")
	}
}
