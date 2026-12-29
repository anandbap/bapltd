package authz

import (
	"testing"
	"time"

	"bap-layers"
)

// underLayers holds the test to a signed-style stack: the baseline realm, changed by edit, and an
// enclave that sets set.
func underLayers(t *testing.T, edit func(*layers.Layer), set map[string]layers.Level) {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	realm := layers.Baseline("r")
	realm.Version, realm.ExpiresAt = 1, expires
	if edit != nil {
		edit(&realm)
	}
	enclave := layers.Layer{Node: "e", Kind: layers.KindEnclave, Parent: "r", Version: 1, ExpiresAt: expires, Set: set}
	previous := PolicyLayers
	PolicyLayers = func() layers.Stack {
		return layers.Stack{Chain: []layers.Slot{{Layer: &realm}, {Layer: &enclave}}}
	}
	t.Cleanup(func() { PolicyLayers = previous })
}

func decideOne(t *testing.T, action, resource string) PairDecision {
	t.Helper()
	p, err := DefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	return p.Evaluate([]string{action}, []string{resource}).Decisions[0]
}

func TestLevelsComeFromTheLayers(t *testing.T) {
	const here = "workspace://current"
	for _, c := range []struct {
		action string
		tier   PermissionTier
	}{
		{"git:status", TierAllow}, {"git:push", TierApprove}, {"exec:unknown", TierApprove},
		{"never:heard:of", TierApprove}, {"credential:access", TierDeny},
	} {
		if got := decideOne(t, c.action, here); got.Tier != c.tier {
			t.Errorf("standalone %s: %s, want %s", c.action, got.Tier, c.tier)
		}
	}

	underLayers(t, nil, map[string]layers.Level{layers.ControlGitPush: layers.Deny, layers.ControlInspect: layers.Passkey,
		layers.ControlInterpreters: layers.Allow})
	if got := decideOne(t, "git:push", here); got.Tier != TierDeny || got.Layer.Node != "e" {
		t.Errorf("enclave denies push: %+v", got)
	}
	if got := decideOne(t, "git:status", here); got.Tier != TierApprove || !got.Passkey {
		t.Errorf("enclave wants a passkey to inspect: %+v", got)
	}
	if got := decideOne(t, "exec:unknown", here); got.Tier != TierApprove {
		t.Errorf("an enclave cannot loosen a locked rule: %+v", got)
	}
}

func TestRealmWithoutAControlRefusesIt(t *testing.T) {
	underLayers(t, func(r *layers.Layer) { delete(r.Rules, layers.ControlUnmatched) }, nil)
	if got := decideOne(t, "never:heard:of", "workspace://current"); got.Tier != TierDeny {
		t.Fatalf("%+v", got)
	}
}

func TestNoLayersDenies(t *testing.T) {
	previous := PolicyLayers
	PolicyLayers = func() layers.Stack { return layers.Stack{Chain: []layers.Slot{{Problem: "missing"}}} }
	t.Cleanup(func() { PolicyLayers = previous })
	if got := decideOne(t, "git:status", "workspace://current"); got.Tier != TierDeny {
		t.Fatalf("%+v", got)
	}
}
