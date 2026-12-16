package authz

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestReplayCacheRefusesAcrossGenerations(t *testing.T) {
	const period = 70 * time.Second
	t0 := time.Unix(1_000_000, 0)
	c := newReplayCache(period, 10)
	if err := c.mark("k", "first", t0); err != nil {
		t.Fatal(err)
	}
	if err := c.mark("k", "late", t0.Add(period-time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id string
		at time.Duration
	}{{"first", time.Second}, {"first", period}, {"late", period + time.Second}, {"late", 2*period - 2*time.Second}} {
		if err := c.mark("k", tc.id, t0.Add(tc.at)); !errors.Is(err, errProofReplayed) {
			t.Fatalf("%s at %s: got %v, want a replay refusal", tc.id, tc.at, err)
		}
	}
	if err := c.mark("other-key", "first", t0.Add(period+2*time.Second)); err != nil {
		t.Fatalf("same jti under another key: %v", err)
	}
}

func TestReplayCacheFullIsNotAReplay(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	c := newReplayCache(time.Minute, 2)
	for _, id := range []string{"a", "b"} {
		if err := c.mark("k", id, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.mark("k", "c", t0); !errors.Is(err, errReplayCacheFull) {
		t.Fatalf("full cache: got %v", err)
	}
	if err := c.mark("k", "a", t0); !errors.Is(err, errProofReplayed) {
		t.Fatalf("replay while full: got %v", err)
	}
	if err := c.mark("k", "c", t0.Add(time.Minute)); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
}

func TestMinterRemembersMoreThanAMinuteOfTraffic(t *testing.T) {
	tm := NewTokenMinter("test-secret", time.Minute)
	for i := 0; i < 300_000; i++ {
		if err := tm.MarkDPoPUsed("k", fmt.Sprintf("proof-%d", i), time.Now().Unix()); err != nil {
			t.Fatalf("proof %d: %v", i, err)
		}
	}
	if err := tm.MarkDPoPUsed("k", "proof-0", time.Now().Unix()); err == nil {
		t.Fatal("a used proof was accepted again")
	}
}
