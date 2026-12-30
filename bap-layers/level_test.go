package layers

import "testing"

func TestLevelOrder(t *testing.T) {
	for _, c := range []struct{ a, b, want Level }{
		{Allow, Typed, Typed},
		{Passkey, Typed, Passkey},
		{Passkey, Deny, Deny},
		{Unset, Allow, Deny},
		{Level(99), Allow, Deny},
	} {
		if got := Stricter(c.a, c.b); got != c.want {
			t.Errorf("Stricter(%s, %s) = %s, want %s", c.a, c.b, got, c.want)
		}
	}
}

func TestParseUnknownLevelFails(t *testing.T) {
	for _, s := range []string{"approve", "", "unset", "ALLOW"} {
		if l, err := ParseLevel(s); err == nil {
			t.Errorf("ParseLevel(%q) = %s, want an error", s, l)
		}
	}
	for _, l := range []Level{Allow, Typed, Passkey, Deny} {
		got, err := ParseLevel(l.String())
		if err != nil || got != l {
			t.Errorf("ParseLevel(%q) = %s, %v", l.String(), got, err)
		}
	}
}

func TestCheckRejectsBadShape(t *testing.T) {
	realm := func(rules map[string]RealmRule) Layer {
		return Layer{Node: "r", Kind: KindRealm, Version: 1, Rules: rules}
	}
	enclave := func() Layer {
		return Layer{Node: "e", Kind: KindEnclave, Parent: "r", Version: 1}
	}
	withExceptions := enclave()
	withExceptions.Exceptions = []Exception{{ID: "x"}}
	withRules := enclave()
	withRules.Rules = map[string]RealmRule{ControlGitPush: {Level: Allow}}
	withCapture := enclave()
	withCapture.PromptCapture = "off"
	realmSet := realm(nil)
	realmSet.Set = map[string]Level{ControlGitPush: Deny}
	switchTyped := enclave()
	switchTyped.Set = map[string]Level{ControlAuditMode: Typed}

	for name, l := range map[string]Layer{
		"no node":                   {Kind: KindRealm, Version: 1},
		"unknown kind":              {Node: "r", Kind: "team", Version: 1},
		"enclave without parent":    {Node: "e", Kind: KindEnclave, Version: 1},
		"floor stricter than level": realm(map[string]RealmRule{ControlGitPush: {Level: Typed, Mode: ModeDefault, Floor: Passkey}}),
		"default without floor":     realm(map[string]RealmRule{ControlGitPush: {Level: Typed, Mode: ModeDefault}}),
		"unknown mode":              realm(map[string]RealmRule{ControlGitPush: {Level: Typed, Mode: "open"}}),
		"unset level":               realm(map[string]RealmRule{ControlGitPush: {}}),
		"switch at typed":           realm(map[string]RealmRule{ControlAuditMode: {Level: Typed}}),
		"enclave switch at typed":   switchTyped,
		"enclave exceptions":        withExceptions,
		"enclave realm rules":       withRules,
		"enclave prompt capture":    withCapture,
		"realm with Set":            realmSet,
	} {
		if err := l.Check(); err == nil {
			t.Errorf("%s: Check passed", name)
		}
	}
	if err := enclave().Check(); err != nil {
		t.Errorf("empty enclave layer: %v", err)
	}
}
