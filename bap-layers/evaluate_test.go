package layers

import (
	"fmt"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func realmLayer(rules map[string]RealmRule) *Layer {
	return &Layer{Node: "r", Kind: KindRealm, Version: 3, ExpiresAt: now.Add(time.Hour), Rules: rules}
}

func enclaveLayer(node, parent string, set map[string]Level) *Layer {
	return &Layer{Node: node, Kind: KindEnclave, Parent: parent, Version: 7, ExpiresAt: now.Add(time.Hour), Set: set}
}

func stack(chain ...*Layer) Stack {
	var st Stack
	for _, l := range chain {
		st.Chain = append(st.Chain, Slot{Layer: l})
	}
	return st
}

func set(control string, l Level) map[string]Level {
	if l == Unset {
		return nil
	}
	return map[string]Level{control: l}
}

func levelsFor(control string) []Level {
	if isSwitch(control) {
		return []Level{Allow, Deny}
	}
	return []Level{Allow, Typed, Passkey, Deny}
}

func TestEnclaveCannotWidenLocked(t *testing.T) {
	for control := range Baseline("r").Rules {
		for _, realm := range levelsFor(control) {
			for _, enclave := range append(levelsFor(control), Unset) {
				st := stack(realmLayer(map[string]RealmRule{control: {Level: realm}}),
					enclaveLayer("e", "r", set(control, enclave)))
				got := Evaluate(st, []string{control}, now)
				want := realm
				if enclave != Unset {
					want = Stricter(realm, enclave)
				}
				if got.Level != want {
					t.Fatalf("%s: realm %s, enclave %s: got %s", control, realm, enclave, got.Level)
				}
			}
		}
	}
}

func TestDefaultRuleStopsAtFloor(t *testing.T) {
	rules := map[string]RealmRule{ControlGitPush: {Level: Passkey, Mode: ModeDefault, Floor: Typed}}
	for _, c := range []struct {
		enclave, want Level
		source        Source
	}{
		{Allow, Typed, SourceRealm},
		{Typed, Typed, SourceEnclave},
		{Deny, Deny, SourceEnclave},
		{Unset, Passkey, SourceRealm},
	} {
		got := Evaluate(stack(realmLayer(rules), enclaveLayer("e", "r", set(ControlGitPush, c.enclave))), []string{ControlGitPush}, now)
		if got.Level != c.want || got.Source != c.source {
			t.Errorf("enclave %s: got %s from %s, want %s from %s", c.enclave, got.Level, got.Source, c.want, c.source)
		}
	}
}

func TestDecisionNamesNodeAndVersion(t *testing.T) {
	st := stack(realmLayer(Baseline("r").Rules), enclaveLayer("e", "r", set(ControlGitPush, Deny)))
	got := Evaluate(st, []string{ControlGitPush}, now)
	if want := (Decision{Level: Deny, Control: ControlGitPush, Node: "e", Version: 7, Source: SourceEnclave}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	got = Evaluate(st, []string{ControlGitLocal}, now)
	if want := (Decision{Level: Allow, Control: ControlGitLocal, Node: "r", Version: 3, Source: SourceRealm}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestFloorIsAlwaysDeny(t *testing.T) {
	for _, control := range FloorControls {
		realm := realmLayer(map[string]RealmRule{control: {Level: Allow}})
		realm.Exceptions = []Exception{{ID: "x", Control: control, Target: "e", Level: Allow, GrantedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}}
		got := Evaluate(stack(realm, enclaveLayer("e", "r", set(control, Allow))), []string{control}, now)
		if got.Level != Deny || got.Source != SourceFloor {
			t.Errorf("%s: got %+v", control, got)
		}
	}
}

func TestBadLayerDenies(t *testing.T) {
	expired := func(l *Layer, at time.Time) *Layer { l.ExpiresAt = at; return l }
	good := func() *Layer { return realmLayer(Baseline("r").Rules) }
	child := func() *Layer { return enclaveLayer("e", "r", nil) }
	cases := []struct {
		name string
		st   Stack
		want Source
	}{
		{"no chain", Stack{}, SourceLayerMissing},
		{"realm missing", Stack{Chain: []Slot{{Problem: "missing"}, {Layer: child()}}}, SourceLayerMissing},
		{"enclave nil", Stack{Chain: []Slot{{Layer: good()}, {}}}, SourceLayerMissing},
		{"realm unsigned", Stack{Chain: []Slot{{Problem: "unsigned"}}}, SourceLayerUnsigned},
		{"enclave unsigned", Stack{Chain: []Slot{{Layer: good()}, {Layer: child(), Problem: "unsigned"}}}, SourceLayerUnsigned},
		{"realm expiring now", stack(expired(good(), now), child()), SourceLayerExpired},
		{"enclave without expiry", stack(good(), expired(child(), time.Time{})), SourceLayerExpired},
	}
	for _, c := range cases {
		got := Evaluate(c.st, []string{ControlInspect}, now)
		if got.Level != Deny || got.Source != c.want {
			t.Errorf("%s: got %s from %s, want deny from %s", c.name, got.Level, got.Source, c.want)
		}
	}
}

func TestNotPermittedDenies(t *testing.T) {
	st := stack(realmLayer(map[string]RealmRule{ControlInspect: {Level: Allow}}),
		enclaveLayer("e", "r", map[string]Level{ControlGitPush: Allow, "made-up": Allow}))
	for _, control := range []string{ControlGitPush, "made-up", ControlUnmatched} {
		got := Evaluate(st, []string{control}, now)
		if got.Level != Deny || got.Source != SourceNotPermitted {
			t.Errorf("%s: got %+v", control, got)
		}
	}
	// No control at all means "unmatched".
	if got := Evaluate(st, nil, now); got.Control != ControlUnmatched || got.Level != Deny {
		t.Errorf("no controls: %+v", got)
	}
}

func TestKillSwitchDenies(t *testing.T) {
	for i, node := range []string{"r", "e"} {
		st := stack(realmLayer(Baseline("r").Rules), enclaveLayer("e", "r", nil))
		st.Chain[i].Layer.KillSwitch = true
		got := Evaluate(st, []string{ControlInspect}, now)
		if got.Level != Deny || got.Source != SourceFrozen || got.Node != node {
			t.Errorf("%s: got %+v", node, got)
		}
	}
}

func TestStrictestControlWins(t *testing.T) {
	st := stack(realmLayer(Baseline("r").Rules))
	got := Evaluate(st, []string{ControlInspect, ControlInstallers, ControlGitPush}, now)
	if got.Level != Deny || got.Control != ControlInstallers {
		t.Fatalf("got %+v", got)
	}
}

func TestDeeperLevelOnlyTightens(t *testing.T) {
	rules := map[string]RealmRule{ControlGitPush: {Level: Passkey, Mode: ModeDefault, Floor: Allow}}
	for _, c := range []struct{ child, grandchild, want Level }{
		{Typed, Allow, Typed},
		{Typed, Deny, Deny},
		{Unset, Allow, Passkey},
	} {
		st := stack(realmLayer(rules), enclaveLayer("e", "r", set(ControlGitPush, c.child)),
			enclaveLayer("s", "e", set(ControlGitPush, c.grandchild)))
		if got := Evaluate(st, []string{ControlGitPush}, now); got.Level != c.want {
			t.Errorf("%s: got %s, want %s", fmt.Sprint(c.child, "/", c.grandchild), got.Level, c.want)
		}
	}
}
