package policy

import "testing"

func TestAnApprovalCoversOnlyItsVariablesAndTrustedInterpreters(t *testing.T) {
	s := NewStore("", "")
	approve := func(c RoleCaller, program string) {
		t.Helper()
		a, err := s.RequestAgentApproval(c, program)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DecideAgentApproval(a.ID, "approve", 1, "", true); err != nil {
			t.Fatal(err)
		}
	}
	assumes := func(c RoleCaller) bool { _, ok := s.AssumableRole(c); return ok }

	one := RoleCaller{Name: "billing", Fingerprint: "script-one", Runtime: "py-3.12"}
	approve(one, "/a/one.py")
	approve(RoleCaller{Name: "billing", Fingerprint: "script-two", Runtime: "py-3.13"}, "/a/two.py")
	other := one
	other.Runtime = "py-3.13"
	if !assumes(other) {
		t.Fatal("an interpreter approved with one script runs every approved script")
	}
	other.Runtime = "unknown"
	if assumes(other) || assumes(RoleCaller{Name: "billing", Fingerprint: "script-one"}) {
		t.Fatal("an unapproved interpreter, or none, was accepted")
	}

	more := one
	more.Env = []string{"API_KEY"}
	if d, _ := s.AgentDecision(more); assumes(more) || d != DecisionUnknown || !s.Uncovered(more) {
		t.Fatalf("a variable nobody approved: %s", d)
	}
	approve(more, "/a/one.py")
	if !assumes(more) || !assumes(one) {
		t.Fatal("approving a variable must not take the first approval away")
	}

	request, err := s.RequestAgentApproval(other, "/a/one.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecideAgentApproval(request.ID, "block", 0, "", false); err != nil {
		t.Fatal(err)
	}
	if assumes(one) || assumes(more) {
		t.Fatal("a block stops the file however it is launched")
	}
}

// A script added from a scan has no interpreter yet: it runs under any trusted one.
func TestAScriptAddedByAnAdminRunsUnderATrustedInterpreter(t *testing.T) {
	s := NewStore("", "")
	add := func(c RoleCaller) {
		a, err := s.RequestAgentApproval(c, "/a/x.py")
		if err == nil {
			_, err = s.DecideAgentApproval(a.ID, "approve", 1, "", true)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	add(RoleCaller{Name: "billing", Fingerprint: "added"})
	run := RoleCaller{Name: "billing", Fingerprint: "added", Runtime: "py"}
	if _, ok := s.AssumableRole(run); ok {
		t.Fatal("an interpreter nobody approved was accepted")
	}
	add(RoleCaller{Name: "billing", Fingerprint: "other", Runtime: "py"})
	if _, ok := s.AssumableRole(run); !ok {
		t.Fatal("an added script did not run under a trusted interpreter")
	}
}
