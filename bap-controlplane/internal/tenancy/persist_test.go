package tenancy

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// A machine refuses a new Realm and an older membership, so both must survive a restart.
func TestTheTreeSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tree.db")
	open := func() (*Store, *sql.DB) {
		t.Helper()
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		s := New()
		if err := s.Persist(db); err != nil {
			t.Fatal(err)
		}
		return s, db
	}

	first, db := open()
	realm := first.Realm()
	e, err := first.AddEnclave("payments")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AssignMachine("asset-a", e.ID); err != nil {
		t.Fatal(err)
	}
	db.Close()

	second, db := open()
	defer db.Close()
	m, ok := second.Membership("asset-a")
	if second.Realm().ID != realm.ID || !ok || m.Enclave != e.ID || m.Version != 1 {
		t.Fatalf("after a restart: realm %+v, membership %+v %v", second.Realm(), m, ok)
	}
	if l, ok := second.Layer(e.ID); !ok || l.Name != "payments" {
		t.Fatalf("the enclave layer was lost: %+v", l)
	}
}

// Control planes sharing a database must not move a machine another one has placed.
func TestEnrolKeepsWhatAnotherNodePlaced(t *testing.T) {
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
	if first.Realm().ID != second.Realm().ID {
		t.Fatalf("two realms: %+v %+v", first.Realm(), second.Realm())
	}
	e, err := first.AddEnclave("payments")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AssignMachine("asset-a", e.ID); err != nil {
		t.Fatal(err)
	}
	m, err := second.Enrol("asset-a", "")
	if err != nil || m.Enclave != e.ID || m.Version != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := second.Chain(m.Enclave); err != nil {
		t.Fatal(err)
	}
}

func TestAMachineInNoEnclaveJoinsTheDefaultOne(t *testing.T) {
	s := New()
	a, err := s.Enrol("asset-a", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Enrol("asset-b", "")
	if err != nil || b.Enclave != a.Enclave {
		t.Fatalf("one default enclave: %+v %+v %v", a, b, err)
	}
	e, err := s.AddEnclave("payments")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AssignMachine("asset-a", e.ID); err != nil {
		t.Fatal(err)
	}
	if m, err := s.Enrol("asset-a", ""); err != nil || m.Enclave != e.ID {
		t.Fatalf("an assigned machine was moved: %+v %v", m, err)
	}
	if _, err := s.Enrol("", ""); err == nil {
		t.Fatal("a sync that names no machine must not be assigned")
	}
}
