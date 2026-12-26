package access

import (
	"testing"
	"time"
)

// A control-plane restart must neither lengthen an access nor bring an ended one back.
func TestExpiryHoldsAcrossARestart(t *testing.T) {
	s := NewStore()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	held, err := s.Open(Request{InstanceID: "i", Action: "HTTP:GET", Resource: "/a", Purpose: "p", Minutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if held, err = s.Decide(held.ID, true, "boss@example.test", 0); err != nil {
		t.Fatal(err)
	}
	waiting, err := s.Open(Request{InstanceID: "i", Action: "HTTP:GET", Resource: "/b", Purpose: "p"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restart := func() *Store {
		r := NewStore()
		r.now = func() time.Time { return now }
		if err := r.RestoreCheckpoint(raw); err != nil {
			t.Fatal(err)
		}
		return r
	}

	now = now.Add(29 * time.Minute)
	if got, ok := restart().Held([]string{"i"}, "HTTP:GET", "/a"); !ok || !got.Until.Equal(held.Until) {
		t.Fatalf("access changed by a restart: %v %v, want until %v", got.Until, ok, held.Until)
	}
	now = now.Add(time.Minute) // ran out while the server was down
	after := restart()
	if _, ok := after.Held([]string{"i"}, "HTTP:GET", "/a"); ok {
		t.Fatal("an ended access came back after a restart")
	}
	now = now.Add(pendingLifetime)
	if _, err := after.Decide(waiting.ID, true, "boss@example.test", 0); err != ErrNotPending {
		t.Fatalf("a stale request could still be approved after a restart: %v", err)
	}
}
