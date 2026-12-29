package authz

import (
	"slices"
	"testing"

	"bap-layers"
)

// askForPasskeys raises every typed approval the current layers ask for to a passkey approval.
func askForPasskeys(t *testing.T) {
	t.Helper()
	previous := PolicyLayers
	raised := currentLayers()
	for _, slot := range raised.Chain {
		for id, rule := range slot.Layer.Rules {
			if rule.Level == layers.Typed {
				rule.Level = layers.Passkey
				slot.Layer.Rules[id] = rule
			}
		}
		for id, level := range slot.Layer.Set {
			if level == layers.Typed {
				slot.Layer.Set[id] = layers.Passkey
			}
		}
	}
	PolicyLayers = func() layers.Stack { return raised }
	t.Cleanup(func() { PolicyLayers = previous })
}

// usePolicy makes the engine evaluate an edited copy of the shipped rules for one test.
func usePolicy(t *testing.T, edit func(*PermissionPolicy)) {
	t.Helper()
	shipped, err := baseDefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	edited := *shipped
	edited.Rules = slices.Clone(shipped.Rules)
	edit(&edited)
	defaultPolicy = &edited
	t.Cleanup(func() { defaultPolicy = shipped })
}
