package authz

import "testing"

func rememberFixtureCommand(t *testing.T, f coachFixture) {
	t.Helper()
	req := f.ask(t, "s1", f.command)
	req.Status = "approved"
	if _, err := RememberApproved(f.zsp, req, 0, "developer"); err != nil {
		t.Fatal(err)
	}
}

// "Remember this" is for the agent that asked (backlog B16).
func TestRememberedRuleRefusedForOtherAgent(t *testing.T) {
	f := newCoachFixture(t)
	rememberFixtureCommand(t, f)
	if matchRememberedRuleFor(f.zsp, "claude-code", f.command, f.ws, "bash") == nil {
		t.Fatal("the agent that asked must keep its rule")
	}
	if matchRememberedRuleFor(f.zsp, "copilot", f.command, f.ws, "bash") != nil {
		t.Fatal("another agent used the rule")
	}
}

func TestRememberedRuleRefusedAfterRepin(t *testing.T) {
	old := ControlPlanePin
	t.Cleanup(func() { ControlPlanePin = old })
	pin := "key-one"
	ControlPlanePin = func() string { return pin }

	f := newCoachFixture(t)
	rememberFixtureCommand(t, f)
	if MatchRememberedRule(f.zsp, f.command, f.ws, "bash") == nil {
		t.Fatal("the rule must match under the pin it was made with")
	}
	pin = "key-two"
	if MatchRememberedRule(f.zsp, f.command, f.ws, "bash") != nil {
		t.Fatal("the rule survived a move to another control plane")
	}
}
