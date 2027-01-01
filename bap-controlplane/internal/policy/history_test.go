package policy

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

const (
	firstPolicy  = "permit(principal, action, resource);"
	secondPolicy = "forbid(principal, action, resource);"
)

func twoVersions(t *testing.T) (*Store, uint64) {
	t.Helper()
	s := NewStore(firstPolicy, "")
	old := s.GetBundle().Version
	if _, ok := s.Publish(secondPolicy, "", false, nil, "pat@example.test", "lock it down", time.Now()); !ok {
		t.Fatal("not published")
	}
	return s, old
}

func TestRestoreMakesANewVersion(t *testing.T) {
	s, old := twoVersions(t)
	before := s.GetBundle().Version
	got, err := s.Restore(old, before, "sam@example.test", "too strict", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != before+1 || got.PolicyCedar != firstPolicy || s.GetBundle().PolicyCedar != firstPolicy {
		t.Fatalf("%+v", got)
	}
	latest := s.History()[0]
	if latest.Version != got.Version || latest.By != "sam@example.test" || latest.Reason != "too strict" || latest.At.IsZero() {
		t.Fatalf("%+v", latest)
	}
	if _, err := s.Restore(999, got.Version, "sam", "x", time.Now()); !errors.Is(err, ErrNoSuchVersion) {
		t.Fatalf("%v", err)
	}
}

func TestRestoreKeepsTheFreezeOn(t *testing.T) {
	s, old := twoVersions(t)
	s.SetKillSwitch(true)
	got, err := s.Restore(old, s.GetBundle().Version, "sam", "back", time.Now())
	if err != nil || !got.KillSwitch || !s.GetBundle().KillSwitch {
		t.Fatalf("the freeze must stay on: %+v %v", got, err)
	}
}

func TestRestoreRefusesAnOldExpectedVersion(t *testing.T) {
	s, old := twoVersions(t)
	if _, err := s.Restore(old, old, "sam", "back", time.Now()); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("%v", err)
	}
	if s.GetBundle().PolicyCedar != secondPolicy {
		t.Fatal("changed")
	}
}

func TestHistorySurvivesACheckpoint(t *testing.T) {
	s, _ := twoVersions(t)
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore("permit(principal, action, resource) when { true };", "")
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	want, got := s.History(), restored.History()
	if len(got) != len(want) || got[0].By != "pat@example.test" || got[0].Cedar != secondPolicy || got[1].Cedar != firstPolicy {
		t.Fatalf("%+v", got)
	}
}

func TestCheckpointWithoutHistoryStillLoads(t *testing.T) {
	s, _ := twoVersions(t)
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	delete(state, "History")
	if raw, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}
	restored := NewStore("", "")
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	got := restored.History()
	if len(got) != 1 || got[0].Cedar != secondPolicy || got[0].Version != restored.GetBundle().Version {
		t.Fatalf("%+v", got)
	}
}

func TestHistoryKeepsTheLastHundred(t *testing.T) {
	s := NewStore(firstPolicy, "")
	for i := range 130 {
		s.Publish([]string{firstPolicy, secondPolicy}[i%2], "", false, nil, "pat", "again", time.Now())
	}
	got := s.History()
	if len(got) != 100 || got[0].Version != s.GetBundle().Version || got[99].Version >= got[0].Version {
		t.Fatalf("%d", len(got))
	}
}
