package sessionhistory

import "testing"

// A handed-over command did not run and was not refused.
func TestHandedOffIsHeldNotRunOrBlocked(t *testing.T) {
	e := Classify(Row{Decision: "handed_off", FullCommand: "git push", Reason: "BAP HANDOFF: a person runs git push"}, Options{})
	if e.Outcome != OutcomePending {
		t.Fatalf("outcome = %q, want %q", e.Outcome, OutcomePending)
	}
	if isAllowed("handed_off") || isBlocked("handed_off") {
		t.Fatal("a handover was counted as run or refused")
	}
}
