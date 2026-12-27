package cmd

import (
	"strings"
	"testing"

	"bap-edge/internal/policystore"
)

// An expired policy refuses every command, so the advice must be the remedy, not a claim about the command.
func TestSuggestionForExpiredPolicy(t *testing.T) {
	reason := "FATAL: " + policystore.ErrPolicyExpired.Error()
	for _, command := range []string{"git status", "curl https://example.test"} {
		got := GenerateSuggestion(command, "git", reason)
		if !strings.Contains(got, "bapedge login") || !strings.Contains(got, "bapedge sync") || strings.Contains(got, "whitelist") {
			t.Errorf("%q: %s", command, got)
		}
	}
}
