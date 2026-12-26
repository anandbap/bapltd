package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
)

func TestOnlyAPersonSetsApproval(t *testing.T) {
	isolate(t)
	t.Setenv("BAP_IN_BROKER", "1")
	for _, value := range []string{"ask", "handoff"} {
		if err := RunConfig([]string{"set", "approval", value}); !errors.Is(err, authz.ErrHighRiskApprovalRequired) {
			t.Fatalf("an agent set approval %s: %v", value, err)
		}
	}
	if !config.ResolveEndpoints().Handoff() {
		t.Fatal("a refused setting was written")
	}
	if err := RunConfig([]string{"set", "--approval", "sometimes"}); err == nil {
		t.Fatal("an unknown value was accepted")
	}
}

// authz cannot read the configuration itself, so the setting only works if cmd wires it up.
func TestHandoffFollowsTheWorkstationSetting(t *testing.T) {
	isolate(t)
	home, _ := os.UserHomeDir()
	if !registeredHandoff() {
		t.Fatal("handoff is not the default")
	}
	if err := config.SaveConfig(config.EndpointsConfig{Approval: "ask"}, filepath.Join(home, ".bap", "config.json")); err != nil {
		t.Fatal(err)
	}
	if registeredHandoff() {
		t.Fatal("the workstation's `ask` setting is not wired to the authorizer")
	}
}
