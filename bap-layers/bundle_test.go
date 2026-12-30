package layers

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

// served is what a control plane sends one machine.
type served struct {
	realm, enclave Layer
	member         Membership
}

func newServed() served {
	return served{
		realm:   *realmLayer(Baseline("r").Rules),
		enclave: *enclaveLayer("e", "r", map[string]Level{ControlGitPush: Passkey}),
		member:  Membership{Asset: "m1", Realm: "r", Enclave: "e", Version: 2, ExpiresAt: now.Add(time.Hour)},
	}
}

func (s served) seal(t *testing.T, key ed25519.PrivateKey) Bundle {
	t.Helper()
	var b Bundle
	for _, l := range []Layer{s.realm, s.enclave} {
		signed, err := Seal(l, key, "k1")
		if err != nil {
			t.Fatal(err)
		}
		b.Layers = append(b.Layers, signed)
	}
	m, err := SealMembership(s.member, key, "k1")
	if err != nil {
		t.Fatal(err)
	}
	b.Membership = &m
	return b
}

func decide(b Bundle, pub ed25519.PublicKey, control string, at time.Time) Decision {
	return Evaluate(b.Stack(pub, "m1"), []string{control}, at)
}

func TestBytesAsSentAndAsCachedDecideAlike(t *testing.T) {
	pub, key := keys(t)
	s := newServed()
	s.realm.Exceptions = []Exception{exception(ControlInstallers, "machine:m1", Allow)}
	sent := s.seal(t, key)
	raw, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	var cached Bundle
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	for control, want := range map[string]Level{
		ControlInspect: Allow, ControlGitPush: Passkey, ControlInterpreters: Typed, ControlExfilTools: Deny,
		ControlInstallers: Allow, FloorCredentials: Deny, "made-up": Deny,
	} {
		online, offline := decide(sent, pub, control, now), decide(cached, pub, control, now)
		if online != offline || online.Level != want {
			t.Errorf("%s: sent %+v, cached %+v, want %s", control, online, offline, want)
		}
	}
	// The exception ends at its own time, with no sync.
	if got := decide(cached, pub, ControlInstallers, now.Add(time.Hour)); got.Level != Deny {
		t.Errorf("after expiry: %+v", got)
	}
}

func TestStackDeniesWhatItCannotProve(t *testing.T) {
	pub, key := keys(t)
	good := newServed().seal(t, key)
	other := newServed()
	other.member.Asset = "m2"
	moved := newServed()
	moved.member.Enclave = "f"
	stale := newServed()
	stale.member.ExpiresAt = now
	_, stranger := keys(t)
	noMember := good
	noMember.Membership = nil
	noEnclave := good
	noEnclave.Layers = good.Layers[:1]
	forged := good
	forgedMember := *newServed().seal(t, stranger).Membership
	forged.Membership = &forgedMember
	asLayer := good
	layerAsMember := SignedMembership(good.Layers[0])
	asLayer.Membership = &layerAsMember
	for name, c := range map[string]struct {
		b    Bundle
		want Source
	}{
		"empty":                   {Bundle{}, SourceLayerMissing},
		"no membership":           {noMember, SourceLayerMissing},
		"no enclave layer":        {noEnclave, SourceLayerMissing},
		"another machine's":       {other.seal(t, key), SourceLayerUnsigned},
		"another enclave's layer": {moved.seal(t, key), SourceLayerMissing},
		"forged membership":       {forged, SourceLayerUnsigned},
		"a layer as membership":   {asLayer, SourceLayerUnsigned},
		"membership expired":      {stale.seal(t, key), SourceLayerExpired},
	} {
		if got := decide(c.b, pub, ControlInspect, now); got.Level != Deny || got.Source != c.want {
			t.Errorf("%s: got %s from %s, want deny from %s", name, got.Level, got.Source, c.want)
		}
	}
}

func TestAcceptRefusesRollback(t *testing.T) {
	pub, key := keys(t)
	first := newServed()
	marks, err := Accept(Marks{}, first.seal(t, key), pub, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if marks.Realm != "r" || marks.Membership != 2 || marks.Nodes["r"] != 3 || marks.Nodes["e"] != 7 {
		t.Fatalf("marks = %+v", marks)
	}
	if _, err := Accept(marks, first.seal(t, key), pub, "m1"); err != nil {
		t.Fatalf("the same versions again: %v", err)
	}
	for name, edit := range map[string]func(*served){
		"older realm":      func(s *served) { s.realm.Version = 2 },
		"older enclave":    func(s *served) { s.enclave.Version = 6 },
		"older membership": func(s *served) { s.member.Version = 1 },
		"another realm": func(s *served) {
			s.realm.Node, s.enclave.Parent, s.member.Realm = "r2", "r2", "r2"
		},
		"another machine": func(s *served) { s.member.Asset = "m2" },
	} {
		s := newServed()
		edit(&s)
		got, err := Accept(marks, s.seal(t, key), pub, "m1")
		if err == nil || got.Membership != marks.Membership || got.Nodes["r"] != 3 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	dropped := first.seal(t, key)
	dropped.Membership = nil
	if _, err := Accept(marks, dropped, pub, "m1"); err == nil {
		t.Error("a dropped membership was accepted")
	}
}

func TestMovedMachineCannotReplayItsOldEnclave(t *testing.T) {
	pub, key := keys(t)
	old := newServed()
	moved := newServed()
	moved.enclave = *enclaveLayer("f", "r", nil)
	moved.member.Enclave, moved.member.Version = "f", 3
	marks, err := Accept(Marks{}, old.seal(t, key), pub, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if marks, err = Accept(marks, moved.seal(t, key), pub, "m1"); err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(marks, old.seal(t, key), pub, "m1"); err == nil {
		t.Fatal("the old enclave was accepted again")
	}
}
