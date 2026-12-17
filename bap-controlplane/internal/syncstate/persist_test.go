package syncstate

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// A redeploy must not make an administrator's request vanish, nor forget what a workstation last reported.
func TestADemandAndTheLastReportSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	first := New()
	if err := first.Persist(openDB(t, path)); err != nil {
		t.Fatal(err)
	}
	first.Hello("ws1", Manifest{Unsent: 7, Version: "1.15.15"}, t0)
	first.Hello("ws2", Manifest{Unsent: 0}, t0)
	first.Request([]string{"ws1"}, "admin", t0)
	first.Report("ws2", Report{DemandID: "auto-1", Sent: 5, Remaining: 0}, t0.Add(time.Minute))

	// A new process: a fresh store reading the same database.
	second := New()
	if err := second.Persist(openDB(t, path)); err != nil {
		t.Fatal(err)
	}
	d := second.Hello("ws1", Manifest{Unsent: 7}, t0.Add(2*time.Minute))
	if d.Action != ActionSweep || d.Reason != ReasonAdmin {
		t.Fatalf("the pending administrator request must still be there after a restart: %+v", d)
	}
	var ws2 *Row
	for _, r := range second.Snapshot(t0.Add(2 * time.Minute)) {
		if r.InstanceID == "ws2" {
			r := r
			ws2 = &r
		}
	}
	if ws2 == nil || ws2.LastSweepSent != 5 || ws2.LastSweepWhy != "backlog" {
		t.Fatalf("the last report must survive a restart: %+v", ws2)
	}
}

func TestAClearedDemandStaysClearedAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.db")
	first := New()
	if err := first.Persist(openDB(t, path)); err != nil {
		t.Fatal(err)
	}
	first.Request([]string{"ws1"}, "admin", t0)
	d := first.Hello("ws1", Manifest{Unsent: 2}, t0)
	first.Report("ws1", Report{DemandID: d.DemandID, Sent: 2}, t0.Add(time.Second))

	second := New()
	if err := second.Persist(openDB(t, path)); err != nil {
		t.Fatal(err)
	}
	if d := second.Hello("ws1", Manifest{Unsent: 0}, t0.Add(time.Minute)); d.Action != ActionNone {
		t.Fatalf("a request already answered must not come back: %+v", d)
	}
}

func TestNoDatabaseStillWorksInMemory(t *testing.T) {
	s := New()
	if err := s.Persist(nil); err != nil {
		t.Fatal(err)
	}
	s.Request([]string{"ws1"}, "admin", t0)
	if d := s.Hello("ws1", Manifest{}, t0); d.Action != ActionSweep {
		t.Fatalf("%+v", d)
	}
}
