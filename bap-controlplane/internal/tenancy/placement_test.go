package tenancy

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func addEnclave(t *testing.T, s *Store, name string, groups ...string) string {
	t.Helper()
	e, err := s.AddEnclave(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroups(e.ID, groups); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

// With no Enclaves of its own a Realm needs no choice; once it has one, a machine is never guessed into any.
func TestAMachineIsNotGuessedIntoAnEnclave(t *testing.T) {
	s := New()
	first, err := s.Enrol("asset-a", "")
	if err != nil {
		t.Fatal(err)
	}
	payments := addEnclave(t, s, "payments")
	if _, err := s.Enrol("asset-b", ""); !errors.Is(err, ErrUnplaced) {
		t.Fatalf("placed without a choice: %v", err)
	}
	if _, ok := s.Membership("asset-b"); ok {
		t.Fatal("a refused machine was recorded")
	}
	if m, err := s.Enrol("asset-b", payments); err != nil || m.Enclave != payments {
		t.Fatalf("%+v %v", m, err)
	}
	if m, err := s.Enrol("asset-a", ""); err != nil || m != first {
		t.Fatalf("an enrolled machine changed: %+v %v", m, err)
	}
}

func TestEnrollingDoesNotMoveAMachine(t *testing.T) {
	s := New()
	payments, trading := addEnclave(t, s, "payments"), addEnclave(t, s, "trading")
	if _, err := s.Enrol("asset-a", payments); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPlacement("asset-a", trading); err == nil {
		t.Fatal("a code for another enclave was accepted")
	}
	if m, err := s.Enrol("asset-a", trading); err != nil || m.Enclave != payments || m.Version != 1 {
		t.Fatalf("enrolling moved the machine: %+v %v", m, err)
	}
	if err := s.CheckPlacement("asset-a", payments); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPlacement("asset-new", ""); !errors.Is(err, ErrUnplaced) {
		t.Fatalf("a new machine with no enclave: %v", err)
	}
}

func TestACodeNamesItsEnclave(t *testing.T) {
	s := New()
	if id, err := s.EnclaveNamed(""); err != nil || id != "" {
		t.Fatalf("no enclaves yet: %q %v", id, err)
	}
	payments := addEnclave(t, s, "payments")
	for _, name := range []string{"payments", "Payments", payments} {
		if id, err := s.EnclaveNamed(name); err != nil || id != payments {
			t.Errorf("%q: %q %v", name, id, err)
		}
	}
	for _, name := range []string{"", "nowhere", s.Realm().ID} {
		if _, err := s.EnclaveNamed(name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestSignInGroupsMustChooseExactlyOneEnclave(t *testing.T) {
	s := New()
	if id, err := s.EnclaveForGroups(nil); err != nil || id != "" {
		t.Fatalf("no enclaves yet: %q %v", id, err)
	}
	payments := addEnclave(t, s, "payments", "pay-dev", "pay-ops")
	addEnclave(t, s, "trading", "traders")
	if id, err := s.EnclaveForGroups([]string{"all-staff", "pay-dev", "pay-ops"}); err != nil || id != payments {
		t.Fatalf("%q %v", id, err)
	}
	for _, groups := range [][]string{nil, {"all-staff"}, {"pay-dev", "traders"}} {
		if id, err := s.EnclaveForGroups(groups); err == nil {
			t.Errorf("%v chose %q", groups, id)
		}
	}
}

func TestAGroupMapsToOneEnclave(t *testing.T) {
	s := New()
	payments := addEnclave(t, s, "payments", "pay-dev")
	trading := addEnclave(t, s, "trading")
	if err := s.SetGroups(trading, []string{"pay-dev"}); err == nil {
		t.Fatal("one group was mapped to two enclaves")
	}
	if err := s.SetGroups(s.Realm().ID, []string{"x"}); err == nil {
		t.Fatal("the realm was given groups")
	}
	if err := s.SetGroups(payments, []string{" pay-dev ", "pay-dev", ""}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Enclaves()
	if err != nil || len(got) != 2 || got[0].Name != "payments" || len(got[0].Groups) != 1 {
		t.Fatalf("%+v", got)
	}
}

// Another control plane's mapping must count, and survive a restart.
func TestGroupMappingsAreShared(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "tree.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, second := New(), New()
	for _, s := range []*Store{first, second} {
		if err := s.Persist(db); err != nil {
			t.Fatal(err)
		}
	}
	payments := addEnclave(t, first, "payments", "pay-dev")
	if id, err := second.EnclaveForGroups([]string{"pay-dev"}); err != nil || id != payments {
		t.Fatalf("%q %v", id, err)
	}
	if _, err := second.Enrol("asset-a", ""); !errors.Is(err, ErrUnplaced) {
		t.Fatalf("the other node did not see the enclave: %v", err)
	}
}
