package tenancy

import (
	"testing"

	"bap-layers"
)

func enclave(t *testing.T, s *Store, name string) Node {
	t.Helper()
	n, err := s.AddEnclave(name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNewStoreHasRealmWithBaseline(t *testing.T) {
	s := New()
	realm := s.Realm()
	if realm.ID == "" || realm.Kind != layers.KindRealm || realm.Parent != "" {
		t.Fatalf("realm = %+v", realm)
	}
	l, ok := s.Layer(realm.ID)
	if !ok || l.Version != 1 || l.Rules[layers.ControlGitPush].Level != layers.Typed {
		t.Fatalf("realm layer = %+v, %v", l, ok)
	}
}

func TestOnlyTwoLevels(t *testing.T) {
	s := New()
	e := enclave(t, s, "payments")
	if _, err := s.AddNode(e.ID, "cards"); err == nil {
		t.Fatal("an enclave under an enclave was accepted")
	}
	chain, err := s.Chain(e.ID)
	if err != nil || len(chain) != 2 || chain[0].ID != s.Realm().ID || chain[1].ID != e.ID {
		t.Fatalf("chain = %+v, %v", chain, err)
	}
	if _, err := s.Chain("nowhere"); err == nil {
		t.Fatal("chain of an unknown node")
	}
}

func TestEnclaveNamesAreUnique(t *testing.T) {
	s := New()
	enclave(t, s, "payments")
	for _, name := range []string{"Payments", " payments ", ""} {
		if _, err := s.AddEnclave(name); err == nil {
			t.Errorf("AddEnclave(%q) was accepted", name)
		}
	}
}

func TestNewEnclaveLayerIsEmpty(t *testing.T) {
	s := New()
	e := enclave(t, s, "payments")
	l, ok := s.Layer(e.ID)
	if !ok || l.Kind != layers.KindEnclave || l.Parent != s.Realm().ID || l.Version != 1 || len(l.Set) != 0 {
		t.Fatalf("layer = %+v, %v", l, ok)
	}
	if err := l.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestLayerIsACopy(t *testing.T) {
	s := New()
	l, _ := s.Layer(s.Realm().ID)
	l.Rules[layers.ControlInstallers] = layers.RealmRule{Level: layers.Allow}
	again, _ := s.Layer(s.Realm().ID)
	if again.Rules[layers.ControlInstallers].Level != layers.Deny {
		t.Fatal("changing a returned layer changed the store")
	}
}

func TestMachineBelongsToOneEnclave(t *testing.T) {
	s := New()
	a, b := enclave(t, s, "a"), enclave(t, s, "b")
	if err := s.AssignMachine("asset-1", a.ID); err != nil {
		t.Fatal(err)
	}
	first, _ := s.Membership("asset-1")
	if err := s.AssignMachine("asset-1", b.ID); err != nil {
		t.Fatal(err)
	}
	second, ok := s.Membership("asset-1")
	if !ok || second.Enclave != b.ID || second.Realm != s.Realm().ID || second.Version <= first.Version {
		t.Fatalf("first %+v, second %+v", first, second)
	}
	// Assigning the same enclave again is not a move.
	if err := s.AssignMachine("asset-1", b.ID); err != nil {
		t.Fatal(err)
	}
	if third, _ := s.Membership("asset-1"); third.Version != second.Version {
		t.Fatalf("version rose without a move: %+v", third)
	}
}

func TestMachineCannotJoinRealm(t *testing.T) {
	s := New()
	for _, id := range []string{s.Realm().ID, "nowhere", ""} {
		if err := s.AssignMachine("asset-1", id); err == nil {
			t.Errorf("assigned to %q", id)
		}
	}
	e := enclave(t, s, "a")
	if err := s.AssignMachine("", e.ID); err == nil {
		t.Error("assigned a machine with no asset id")
	}
}

func TestUnknownAssetHasNoMembership(t *testing.T) {
	if m, ok := New().Membership("asset-9"); ok {
		t.Fatalf("membership = %+v", m)
	}
}

func TestCheckpointRoundTrip(t *testing.T) {
	s := New()
	e := enclave(t, s, "payments")
	if err := s.AssignMachine("asset-1", e.ID); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := New()
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if restored.Realm().ID != s.Realm().ID {
		t.Fatalf("realm %s, want %s", restored.Realm().ID, s.Realm().ID)
	}
	m, ok := restored.Membership("asset-1")
	if !ok || m.Enclave != e.ID {
		t.Fatalf("membership = %+v, %v", m, ok)
	}
	if l, ok := restored.Layer(e.ID); !ok || l.Name != "payments" {
		t.Fatalf("layer = %+v, %v", l, ok)
	}
	for _, bad := range []string{`{}`, `not json`} {
		if err := restored.RestoreCheckpoint([]byte(bad)); err == nil {
			t.Errorf("restored %q", bad)
		}
	}
	if restored.Realm().ID != s.Realm().ID {
		t.Fatal("a refused checkpoint changed the store")
	}
}
