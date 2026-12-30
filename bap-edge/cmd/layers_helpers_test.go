package cmd

import (
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-layers"
)

// underBaseline holds the test to the shipped baseline, changed by edit.
func underBaseline(t *testing.T, edit func(*layers.Layer)) {
	t.Helper()
	previous := authz.PolicyLayers
	t.Cleanup(func() { authz.PolicyLayers = previous })
	authz.PolicyLayers = func() layers.Stack {
		realm := layers.Baseline("r")
		realm.Version, realm.ExpiresAt = 1, time.Now().Add(time.Hour)
		if edit != nil {
			edit(&realm)
		}
		return layers.Stack{Chain: []layers.Slot{{Layer: &realm}}}
	}
}

// buildsNeedApproval is a realm under which builds and tests need a typed approval.
func buildsNeedApproval(t *testing.T) {
	t.Helper()
	underBaseline(t, func(realm *layers.Layer) {
		rule := realm.Rules[layers.ControlBuildTest]
		rule.Level = layers.Typed
		realm.Rules[layers.ControlBuildTest] = rule
	})
}

// passkeyLevels raises every typed approval of the baseline to a passkey approval.
func passkeyLevels(t *testing.T) {
	t.Helper()
	underBaseline(t, func(realm *layers.Layer) {
		for id, rule := range realm.Rules {
			if rule.Level == layers.Typed {
				rule.Level = layers.Passkey
				realm.Rules[id] = rule
			}
		}
	})
}
