package access

import (
	"testing"
	"time"
)

func TestARequestOutlivesItsAgentOnlyForTheSameProgram(t *testing.T) {
	s := NewStore()
	r, err := s.Open(Request{InstanceID: "first", Action: "HTTP:GET", Resource: "/a", Purpose: "p", Program: "report"})
	if err != nil {
		t.Fatal(err)
	}
	exited := func(id string) bool { return id == "first" }
	if _, err := s.Decide(r.ID, true, "boss@example.test", 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Adopt("report", "second", "HTTP:GET", "/a", exited); ok {
		t.Fatal("an access approved while its agent ran moved")
	}
	s.Carry(r.ID)
	if _, ok := s.Adopt("other", "second", "HTTP:GET", "/a", exited); ok {
		t.Fatal("another program took the access")
	}
	got, ok := s.Adopt("report", "second", "HTTP:GET", "/a", exited)
	if !ok || got.InstanceID != "second" || got.Status != Active {
		t.Fatalf("not picked up: %v %+v", ok, got)
	}
	if _, ok := s.Adopt("report", "third", "HTTP:GET", "/a", func(string) bool { return true }); ok {
		t.Fatal("one approval served two runs")
	}
}

func TestAccessLifecycle(t *testing.T) {
	s := NewStore()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	ask := Request{InstanceID: "child", Action: "HTTP:GET", Resource: "/a", Purpose: "month end"}

	for name, bad := range map[string]Request{
		"wildcard":   {InstanceID: "i", Action: "HTTP:GET", Resource: "/a*", Purpose: "p"},
		"no purpose": {InstanceID: "i", Action: "HTTP:GET", Resource: "/a"},
		"too long":   {InstanceID: "i", Action: "HTTP:GET", Resource: "/a", Purpose: "p", Minutes: MaxMinutes + 1},
	} {
		if _, err := s.Open(bad); err != ErrInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	r, err := s.Open(ask)
	if err != nil || r.Minutes != DefaultMinutes {
		t.Fatal(r, err)
	}
	if _, ok := s.Held([]string{"child"}, "HTTP:GET", "/a"); ok {
		t.Fatal("a pending request grants access")
	}
	if _, err := s.Decide(r.ID, true, "boss@example.test", 61); err != ErrLonger {
		t.Fatal(err)
	}
	if _, err := s.Decide(r.ID, true, "boss@example.test", 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Held([]string{"child", "parent"}, "HTTP:GET", "/a"); !ok {
		t.Fatal("the holder has no access")
	}
	if _, ok := s.Held([]string{"parent"}, "HTTP:GET", "/a"); ok {
		t.Fatal("a parent gained its child's access")
	}
	now = now.Add(time.Hour)
	if _, ok := s.Held([]string{"child"}, "HTTP:GET", "/a"); ok {
		t.Fatal("access outlived its time")
	}

	r, _ = s.Open(ask)
	_, _ = s.Decide(r.ID, true, "boss@example.test", 0)
	if _, err := s.Revoke(r.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore()
	restored.now = s.now
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.Held([]string{"child"}, "HTTP:GET", "/a"); ok {
		t.Fatal("a revoked access came back after a restore")
	}
}
