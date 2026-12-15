package main

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestReplayCache(t *testing.T) {
	const period = 70 * time.Second
	t0 := time.Unix(1_000_000, 0)
	c := newReplayCache(period, 3)
	if err := c.mark("k", "first", t0); err != nil {
		t.Fatal(err)
	}
	if err := c.mark("k", "first", t0); !errors.Is(err, errProofReplayed) {
		t.Fatalf("same proof at once: %v", err)
	}
	if err := c.mark("other-key", "first", t0); err != nil {
		t.Fatalf("the same jti under another key is another proof: %v", err)
	}

	// Recorded just before a rotation, still refused for a full period after it.
	late := t0.Add(period - time.Second)
	if err := c.mark("k", "late", late); err != nil {
		t.Fatal(err)
	}
	if err := c.mark("k", "late", late.Add(period)); !errors.Is(err, errProofReplayed) {
		t.Fatalf("proof forgotten inside its period: %v", err)
	}

	// After two quiet periods nothing is held.
	if err := c.mark("k", "late", t0.Add(10*period)); err != nil {
		t.Fatalf("entries outlived both generations: %v", err)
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
	err := c.mark("k", "c", t0)
	if !errors.Is(err, errReplayCacheFull) || errors.Is(err, errProofReplayed) {
		t.Fatalf("a full cache must say so: %v", err)
	}
	if err := c.mark("k", "a", t0); !errors.Is(err, errProofReplayed) {
		t.Fatalf("a full cache must still recognise a replay: %v", err)
	}
}

// The cost of one request must not grow with the number of proofs already remembered.
func BenchmarkReplayCache(b *testing.B) {
	for _, held := range []int{1_000, 200_000} {
		b.Run(fmt.Sprintf("held=%d", held), func(b *testing.B) {
			c := newReplayCache(time.Hour, 1<<30)
			now := time.Now()
			for i := 0; i < held; i++ {
				_ = c.mark("seed", fmt.Sprint(i), now)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = c.mark("k", fmt.Sprint(i), now)
			}
		})
	}
}
