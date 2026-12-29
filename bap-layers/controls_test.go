package layers

import "testing"

func TestBaselineMatchesSpec(t *testing.T) {
	want := map[string]Level{
		"inspect": Allow, "git-local": Allow, "git-sync": Allow, "workspace-edit": Allow, "build-test": Allow,
		"git-rewrite": Typed, "git-push": Typed, "interpreters": Typed, "network-egress": Typed,
		"destructive-admin": Typed, "unmatched": Typed,
		"exfil-tools": Deny, "installers": Deny, "public-registry": Deny,
		"hooks-disabled": Deny, "audit-mode": Deny, "dev-override": Deny, "insecure-tls": Deny, "auto-approve": Deny,
	}
	b := Baseline("acme")
	if len(b.Rules) != len(want) {
		t.Errorf("baseline has %d rules, want %d", len(b.Rules), len(want))
	}
	for id, level := range want {
		if got := b.Rules[id].Level; got != level {
			t.Errorf("%s = %s, want %s", id, got, level)
		}
	}
	if err := b.Check(); err != nil {
		t.Errorf("baseline does not pass Check: %v", err)
	}
}

func TestBaselineIsAllLocked(t *testing.T) {
	for id, r := range Baseline("acme").Rules {
		if r.Mode == ModeDefault {
			t.Errorf("%s is not locked", id)
		}
	}
}

func TestBaselineHasNoFloorEntries(t *testing.T) {
	for _, id := range FloorControls {
		if _, ok := Baseline("acme").Rules[id]; ok {
			t.Errorf("%s must not be a layer entry: it is fixed in code", id)
		}
		if !IsFloor(id) {
			t.Errorf("IsFloor(%q) = false", id)
		}
	}
	if IsFloor(ControlGitPush) {
		t.Error("git-push is not a floor control")
	}
}
