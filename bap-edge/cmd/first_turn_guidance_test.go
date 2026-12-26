package cmd

import "testing"

func TestPermitGuidanceIsAddedOncePerSession(t *testing.T) {
	t.Setenv("BAP_ZSP_DIR", t.TempDir())
	for _, step := range []struct {
		event, session, text string
		want                 bool
	}{
		{"UserPromptSubmit", "no-start", "a", true}, // a client that sends no session start
		{"UserPromptSubmit", "no-start", "a", false},
		{"SessionStart", "no-start", "a", true},     // again after a compaction
		{"UserPromptSubmit", "no-start", "b", true}, // the text changed
		{"UserPromptSubmit", "other", "a", true},
	} {
		if got := guidanceDue(step.event, step.session, step.text); got != step.want {
			t.Errorf("%+v: got %v", step, got)
		}
	}
}
