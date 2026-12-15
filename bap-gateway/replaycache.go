package main

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

var (
	errProofReplayed = errors.New("DPoP proof replayed (jti already used at this gateway)")
	// errReplayCacheFull is a capacity problem, not a verdict on the request. It is refused because a
	// proof that cannot be remembered could be replayed.
	errReplayCacheFull = errors.New("gateway replay cache is full; retry shortly")
)

// replayCache remembers proof IDs in two generations. A new proof goes into the current one; when a
// generation is older than period it becomes the previous one and the previous one is dropped whole.
// An ID is therefore remembered for at least period, and no request ever scans the entries.
type replayCache struct {
	mu                sync.Mutex
	period            time.Duration
	limit             int // entries per generation
	started           time.Time
	current, previous map[[16]byte]struct{}
}

func newReplayCache(period time.Duration, limit int) *replayCache {
	return &replayCache{period: period, limit: limit, current: map[[16]byte]struct{}{}}
}

// mark records the proof. It returns errProofReplayed if it was already recorded.
func (c *replayCache) mark(jkt, jti string, now time.Time) error {
	sum := sha256.Sum256([]byte(jkt + "\x00" + jti))
	key := [16]byte(sum[:16])

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started.IsZero() {
		c.started = now
	}
	switch age := now.Sub(c.started); {
	case age >= 2*c.period:
		c.previous, c.current, c.started = nil, map[[16]byte]struct{}{}, now
	case age >= c.period:
		c.previous, c.current, c.started = c.current, map[[16]byte]struct{}{}, c.started.Add(c.period)
	}
	if _, seen := c.current[key]; seen {
		return errProofReplayed
	}
	if _, seen := c.previous[key]; seen {
		return errProofReplayed
	}
	if len(c.current) >= c.limit {
		return errReplayCacheFull
	}
	c.current[key] = struct{}{}
	return nil
}
