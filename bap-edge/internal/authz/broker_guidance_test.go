package authz

import (
	"errors"
	"strings"
	"testing"
)

func TestRaisesApprovalRequest(t *testing.T) {
	policy, err := DefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	commit := []ZSPActionCheck{{Action: "git:commit:write", CanonicalResource: "repo:local"}}
	workspace := []string{"workspace://current"}
	allowed := PolicyEvaluation{}
	for name, tc := range map[string]struct {
		auto      string
		checks    []ZSPActionCheck
		resources []string
		decision  PolicyEvaluation
		err       error
		want      bool
	}{
		"used up grant":        {"1", commit, workspace, allowed, ErrGrantBurned, true},
		"expired grant":        {"1", commit, workspace, allowed, ErrGrantExpired, true},
		"no grant":             {"1", commit, workspace, allowed, ErrZeroStandingPrivilegeViolation, true},
		"other action granted": {"1", commit, workspace, allowed, ErrActionNotGranted, true},
		"manual grant mode":    {"0", commit, workspace, allowed, ErrGrantBurned, false},
		"unrelated failure":    {"1", commit, workspace, allowed, errors.New("disk failure"), false},
		"outside workspace": {"1", []ZSPActionCheck{{Action: "git:commit:write", EscapesWorkspace: true}},
			workspace, allowed, ErrGrantBurned, false},
		"outside boundary": {"1", commit, []string{"system://local"}, allowed, ErrGrantBurned, false},
		"unnamed resource": {"1", commit, nil, allowed, ErrGrantBurned, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BAP_ZSP_AUTO_GRANTS", tc.auto)
			if got := RaisesApprovalRequest(policy, tc.checks, tc.resources, tc.decision, tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("policy denial never raises", func(t *testing.T) {
		denied := policy.Evaluate([]string{"credential:read"}, workspace)
		if len(denied.Denied) == 0 {
			t.Fatal("fixture action is not denied")
		}
		if RaisesApprovalRequest(policy, commit, workspace, denied, ErrHighRiskApprovalRequired) {
			t.Fatal("a denied action raised a request")
		}
	})
	t.Run("approval tier raises in either mode", func(t *testing.T) {
		push := policy.Evaluate([]string{"git:push:write"}, workspace)
		for _, auto := range []string{"0", "1"} {
			t.Setenv("BAP_ZSP_AUTO_GRANTS", auto)
			if !RaisesApprovalRequest(policy, commit, workspace, push, ErrGrantBurned) {
				t.Fatalf("auto=%s: no request", auto)
			}
		}
	})
}

func TestRefusalGuidanceMatchesGrantMode(t *testing.T) {
	// Manual mode hands the developer the command; neither mode tells the agent to issue a permit.
	const askDeveloper = "ask the developer to run this"
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "1")
	broker := ZSPDenialSuggestion(ErrGrantBurned, "p", "s", "g", "git:commit:write", nil, "C:/ws")
	if strings.Contains(broker, askDeveloper) || !strings.Contains(broker, "Do NOT run bapedge zsp authorize") || !strings.Contains(broker, "git:commit:write") {
		t.Fatalf("broker guidance = %q", broker)
	}
	t.Setenv("BAP_ZSP_AUTO_GRANTS", "0")
	if manual := ZSPDenialSuggestion(ErrGrantBurned, "p", "s", "g", "git:commit:write", nil, "C:/ws"); !strings.Contains(manual, askDeveloper) {
		t.Fatalf("manual guidance = %q", manual)
	}
}
