package passkey

import (
	"testing"
	"time"
)

func TestListPendingLeavesOutAnsweredAndExpired(t *testing.T) {
	s := NewStore()
	start := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	now := start
	s.now = func() time.Time { return now }
	file := func(id string, made, life time.Duration) {
		t.Helper()
		if err := s.Pending(Request{Version: 1, RequestID: id, Workstation: "w", User: "dev@example.test",
			CreatedAt: start.Add(made).Format(time.RFC3339), ExpiresAt: start.Add(life).Format(time.RFC3339)}, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	file("newer", time.Minute, time.Hour)
	file("older", 0, time.Hour)
	file("denied", 0, time.Hour)
	file("short", 0, time.Minute)
	if err := s.Deny("denied", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	now = start.Add(2 * time.Minute)
	got := s.ListPending()
	if len(got) != 2 || got[0].Request.RequestID != "older" || got[1].Request.RequestID != "newer" {
		t.Fatalf("%+v", got)
	}
}
