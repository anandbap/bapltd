package syncstate

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func TestNoBacklogMeansNoSweep(t *testing.T) {
	s := New()
	if d := s.Hello("ws1", Manifest{Unsent: 0}, t0); d.Action != ActionNone {
		t.Fatalf("nothing to send, got %+v", d)
	}
}

func TestBacklogFromAWorkstationThatNeverReportedIsSwept(t *testing.T) {
	s := New()
	d := s.Hello("ws1", Manifest{Unsent: 12}, t0)
	if d.Action != ActionSweep || d.Reason != ReasonBacklog || d.DemandID == "" {
		t.Fatalf("a workstation holding 12 unsent events and never heard from must be swept: %+v", d)
	}
}

func TestBacklogIsNotSweptWhileEventsAreArriving(t *testing.T) {
	s := New()
	s.NoteEvent("ws1", t0.Add(-time.Minute))
	if d := s.Hello("ws1", Manifest{Unsent: 3}, t0); d.Action != ActionNone {
		t.Fatalf("events arrived a minute ago, the normal flush is working: %+v", d)
	}
	if d := s.Hello("ws1", Manifest{Unsent: 3}, t0.Add(10*time.Minute)); d.Action != ActionSweep {
		t.Fatalf("ten minutes with no events and a backlog must be swept: %+v", d)
	}
}

func TestAutomaticSweepsAreRateLimited(t *testing.T) {
	s := New()
	if d := s.Hello("ws1", Manifest{Unsent: 5}, t0); d.Action != ActionSweep {
		t.Fatal("first check-in should sweep")
	}
	if d := s.Hello("ws1", Manifest{Unsent: 5}, t0.Add(30*time.Second)); d.Action != ActionNone {
		t.Fatalf("a second sweep inside the cooldown would loop: %+v", d)
	}
	if d := s.Hello("ws1", Manifest{Unsent: 5}, t0.Add(3*time.Minute)); d.Action != ActionSweep {
		t.Fatalf("after the cooldown it may try again: %+v", d)
	}
}

func TestAdministratorDemandIsRepeatedUntilReported(t *testing.T) {
	s := New()
	s.NoteEvent("ws1", t0) // healthy: only the administrator's request can cause a sweep
	if n := s.Request([]string{"ws1", ""}, "admin", t0); n != 1 {
		t.Fatalf("asked %d", n)
	}
	first := s.Hello("ws1", Manifest{}, t0.Add(time.Second))
	if first.Action != ActionSweep || first.Reason != ReasonAdmin {
		t.Fatalf("%+v", first)
	}
	again := s.Hello("ws1", Manifest{}, t0.Add(5*time.Second))
	if again.DemandID != first.DemandID {
		t.Fatalf("an unreported demand must be repeated unchanged: %+v vs %+v", again, first)
	}
	// An unrelated report must not hide the request.
	s.Report("ws1", Report{DemandID: "something-else", Sent: 1}, t0.Add(6*time.Second))
	if d := s.Hello("ws1", Manifest{}, t0.Add(7*time.Second)); d.Action != ActionSweep {
		t.Fatalf("report for another id cleared the request: %+v", d)
	}
	s.Report("ws1", Report{DemandID: first.DemandID, Sent: 7, Remaining: 0}, t0.Add(8*time.Second))
	if d := s.Hello("ws1", Manifest{}, t0.Add(9*time.Second)); d.Action != ActionNone {
		t.Fatalf("a reported demand must clear: %+v", d)
	}
}

func TestRequestingTwiceDoesNotStackDemands(t *testing.T) {
	s := New()
	s.Request([]string{"ws1"}, "a", t0)
	id := s.Hello("ws1", Manifest{}, t0).DemandID
	s.Request([]string{"ws1"}, "b", t0.Add(time.Minute))
	if got := s.Hello("ws1", Manifest{}, t0.Add(time.Minute)).DemandID; got != id {
		t.Fatalf("second request replaced the first: %q vs %q", got, id)
	}
}

func TestSnapshotNamesWhatNeedsAttentionFirst(t *testing.T) {
	s := New()
	s.NoteEvent("ok", t0)
	s.Hello("ok", Manifest{}, t0)
	s.Hello("held", Manifest{Unsent: 4, Refused: 1, OldestUnsent: "2026-12-17T10:00:00Z"}, t0)
	s.Hello("quiet", Manifest{}, t0.Add(-time.Hour))
	s.Request([]string{"asked"}, "admin", t0)
	rows := s.Snapshot(t0.Add(time.Minute))
	want := []string{"sweep_requested", "not_checking_in", "backlog", "in_sync"}
	if len(rows) != 4 {
		t.Fatalf("%+v", rows)
	}
	for i, w := range want {
		if rows[i].Status != w {
			t.Errorf("row %d: want %s, got %s (%s)", i, w, rows[i].Status, rows[i].InstanceID)
		}
	}
	if rows[2].Unsent != 4 || rows[2].Refused != 1 {
		t.Errorf("backlog row lost its counts: %+v", rows[2])
	}
}

func TestReportIsShownWithWhetherItWasDemanded(t *testing.T) {
	s := New()
	s.Request([]string{"ws1"}, "admin", t0)
	d := s.Hello("ws1", Manifest{Unsent: 9}, t0)
	s.Report("ws1", Report{DemandID: d.DemandID, Sent: 9, Remaining: 0, Errors: []string{"one batch refused"}}, t0.Add(time.Second))
	r := s.Snapshot(t0.Add(2 * time.Second))[0]
	if r.LastSweepSent != 9 || r.LastSweepWhy != "requested" || r.LastSweepErr != "one batch refused" || r.Status != "in_sync" {
		t.Errorf("%+v", r)
	}
}
