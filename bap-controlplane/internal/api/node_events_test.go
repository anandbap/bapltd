package api

import (
	"fmt"
	"testing"

	"bap-controlplane/pkg/types"
)

func TestFeedsReachTheOtherNodeOnceAndStayCapped(t *testing.T) {
	a, b := twoNodes(t)
	for _, s := range []*Server{a, b} {
		feed, err := newNodeFeed(s.sessionStore.PersistenceDB(), nil)
		if err != nil {
			t.Fatal(err)
		}
		s.shareFeeds(feed)
	}
	sync := func() {
		for _, s := range []*Server{a, b, a, b} {
			if err := s.syncFeeds(); err != nil {
				t.Fatal(err)
			}
		}
	}
	stream := make(chan *types.AgentActivityEvent, 4)
	b.activitySubs[stream] = struct{}{}
	a.IngestActivity(&types.AgentActivityEvent{SessionID: "from-a", Action: "repo:read"})
	a.events.add("register", "m1", "hello")
	a.agentActivity.record(agentCall{Action: "repo:read", Allowed: true})
	b.events.add("register", "m1", "hello") // the same event on both nodes counts twice, in one row
	sync()
	if len(stream) != 1 {
		t.Fatalf("the other node's stream got %d events", len(stream))
	}
	for name, s := range map[string]*Server{"a": a, "b": b} {
		calls, _ := s.agentActivity.snapshot(nil)
		events := s.events.snapshot()
		if len(s.activities) != 1 || len(calls) != 1 || len(events) != 1 || events[0].Count != 2 {
			t.Fatalf("node %s: %d activities, %d calls, events %+v", name, len(s.activities), len(calls), events)
		}
	}

	for i := range eventsPerKind + 20 {
		a.events.add("sync", fmt.Sprint("m", i), "")
	}
	sync()
	var rows int
	if err := a.feed.db.QueryRow(`SELECT COUNT(*) FROM node_event WHERE kind = ?`, feedMachine+"sync").Scan(&rows); err != nil || rows != eventsPerKind {
		t.Fatalf("rows kept: %d %v", rows, err)
	}
}

func TestCustomCategoriesAreSaved(t *testing.T) {
	dir := t.TempDir()
	a := durableFixture(t, dir)
	a.customCategories = []types.WorkCategoryMeta{{ID: "x", Name: "X"}}
	if err := a.commitAuthority(); err != nil {
		t.Fatal(err)
	}
	if got := durableFixture(t, dir).customCategories; len(got) != 1 || got[0].ID != "x" {
		t.Fatalf("after a reload: %+v", got)
	}
}
