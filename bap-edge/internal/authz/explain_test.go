package authz

import "testing"

func TestExplainCommandMatchesTheAutomaticPath(t *testing.T) {
	_, ws := batchFixture(t)
	policy, err := DefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		command string
		outcome string
	}{
		{"git status", "auto-permit"},
		{"git commit -m 'fix(zsp): x'", "auto-permit"},
		{"go test ./...", "auto-permit"},
		{"git checkout main", "auto-permit"},
		{"git push origin main", "needs-approval"},
		{"git status; git push origin main", "needs-approval"},
		{"python run.py", "needs-approval"},
		{"git commit -m \"$(helper)\"", "needs-approval"},
	}
	for _, c := range cases {
		v := ExplainCommand(policy, c.command, ws, "bash")
		if v.Outcome != c.outcome {
			t.Errorf("%s: outcome %q (%s), want %q", c.command, v.Outcome, v.Reason, c.outcome)
		}
		if v.Reason == "" {
			t.Errorf("%s: no reason given", c.command)
		}
		// The explanation must agree with what the broker actually does.
		_, candidate := automaticBatchChecks(c.command, ws, "bash")
		if v.AutoPermit && !candidate {
			t.Errorf("%s: explained as auto-permit but not an automatic candidate", c.command)
		}
	}
}

func TestIsReadOnlyPolicyControl(t *testing.T) {
	for _, ok := range [][]string{
		{"bapedge", "policy"}, {"bapedge", "policy", "show"}, {"bapedge", "policy", "test", "git status"},
		{"bapedge", "policy", "explain", "x"}, {"bapedge.exe", "policy", "--json"},
	} {
		if !IsReadOnlyPolicyControl(ok) {
			t.Errorf("read-only policy command refused: %v", ok)
		}
	}
	for _, bad := range [][]string{
		{"bapedge", "policy", "set", "git-push", "allow"}, {"bapedge", "policy", "preset", "developer"},
		{"bapedge", "policy", "reset"}, {"bapedge", "policy", "suggest"}, {"bapedge", "zsp", "status"}, {"bapedge", "status"},
	} {
		if IsReadOnlyPolicyControl(bad) {
			t.Errorf("policy change admitted as read-only: %v", bad)
		}
	}
}
