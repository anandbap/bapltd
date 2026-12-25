package discovery

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// Two nodes on one database: each sees what the other stored.
func TestTwoInventoriesOnOneDatabaseAgree(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	open := func() *Inventory {
		inv, err := NewInventory(db)
		if err != nil {
			t.Fatal(err)
		}
		inv.shared = true
		return inv
	}
	a, b := open(), open()
	now := time.Now().UTC()
	report := Report{Version: 1, RunID: "run-1", StartedAt: now, CompletedAt: now, Status: "complete", Scopes: []ScopeResult{{ID: "s", Status: "complete"}},
		Observations: []Observation{{Key: "k", Kind: "agent_process", Evidence: "running", Name: "claude", PID: 7, Birth: "b1", Scope: "s", ObservedAt: now}}}
	if _, err := a.Ingest("host-one", "u@example.test", report); err != nil {
		t.Fatal(err)
	}
	if got := len(b.Reports()); got != 1 {
		t.Fatalf("reports on the other node: %d", got)
	}
	if dup, err := b.Ingest("host-one", "u@example.test", report); err != nil || !dup {
		t.Fatalf("the same run on the other node: duplicate %v, %v", dup, err)
	}
	epoch, err := a.Trigger("fleet", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	err = b.loadDirective()
	b.mu.Unlock()
	if err != nil || b.EpochFor("host-one") != epoch {
		t.Fatalf("scan request on the other node: %d, want %d (%v)", b.EpochFor("host-one"), epoch, err)
	}
}

// Assets stored before the host column keep their reviewed state through the upgrade.
func TestAnUpgradedInventoryKeepsDispositions(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC()
	report := func(run string) Report {
		return Report{Version: 1, RunID: run, StartedAt: now, CompletedAt: now, Status: "complete", Scopes: []ScopeResult{{ID: "s", Status: "complete"}},
			Observations: []Observation{{Key: "k", Kind: "agent_process", Evidence: "running", Name: "claude", PID: 7, Birth: "b1", Scope: "s", ObservedAt: now}}}
	}
	old, err := NewInventory(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Ingest("host-one", "u@example.test", report("run-1")); err != nil {
		t.Fatal(err)
	}
	if err := old.Disposition(assetID("host-one", "k"), "acknowledged", "reviewed", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE discovery_assets SET host = ''`); err != nil {
		t.Fatal(err)
	}
	upgraded, err := NewInventory(db)
	if err != nil {
		t.Fatal(err)
	}
	upgraded.shared = true
	if _, err := upgraded.Ingest("host-one", "u@example.test", report("run-2")); err != nil {
		t.Fatal(err)
	}
	if got := upgraded.assets[assetID("host-one", "k")]; got.Disposition != "acknowledged" || got.Reason != "reviewed" {
		t.Fatalf("after the upgrade: %+v", got)
	}
}
