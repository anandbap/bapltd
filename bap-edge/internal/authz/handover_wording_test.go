package authz

import (
	"strings"
	"testing"
)

func TestARefusalReadsAsWorkForAPerson(t *testing.T) {
	for name, refusal := range map[string]string{
		"policy rule": PolicyDenialSuggestion("fs:read on x", "This is"),
		"credential":  "BAP POLICY DENIAL: Access to credential file \".env\" is permanently denied",
		"protected":   "BAP ZERO-TRUST SECURITY VIOLATION: redirection may not modify protected asset \"CLAUDE.md\"",
		"invariant":   "Security Invariant Violation: Direct modification or tampering with BAP protected asset",
	} {
		got, ok := AsHandover(refusal)
		if !ok || !strings.HasPrefix(got, "BAP: a person needs to run this.") {
			t.Fatalf("%s: not reworded: %q", name, got)
		}
		for _, harsh := range []string{"DENIAL", "denied", "VIOLATION", "Violation", "forbidden"} {
			if strings.Contains(got, harsh) {
				t.Errorf("%s: still says %q: %s", name, harsh, got)
			}
		}
		if !strings.Contains(got, "Do not retry") {
			t.Errorf("%s: the agent is not told to stop trying: %s", name, got)
		}
	}
}

func TestACredentialHandoverNeverAsksForTheSecret(t *testing.T) {
	got, _ := AsHandover("BAP POLICY DENIAL: Access to credential file \".env\" is permanently denied")
	if !strings.Contains(got, "Do not ask them to paste") {
		t.Fatalf("got %q", got)
	}
}

func TestOtherRefusalsAreLeftAlone(t *testing.T) {
	for _, text := range []string{HandOverNotice("git push"), "HUMAN APPROVAL REQUIRED: req-1", "BAP BOUNDARY: x", ""} {
		if got, ok := AsHandover(text); ok || got != text {
			t.Errorf("%q changed to %q", text, got)
		}
	}
}
