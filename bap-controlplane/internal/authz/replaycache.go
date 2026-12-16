package authz

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

var (
	errProofReplayed = errors.New("DPoP proof replayed (jti already used)")
	// errReplayCacheFull is a capacity problem, not a verdict on the request. The request is refused
	// because a proof that cannot be remembered could be replayed.
	errReplayCacheFull = errors.New("control plane replay cache is full; retry shortly")
)

// A proof is accepted from 5s before its iat until DPoPWindow after it, so IDs are kept a little
// longer than that. A million per generation is about 14,000 proofs/s sustained.
const (
	proofRetention  = DPoPWindow + 10*time.Second
	proofCacheLimit = 1_000_000
)

// replayCache remembers proof IDs in two generations, like the gateway's. A new proof goes into the
// current one; when a generation is older than period it becomes the previous one and the previous one
// is dropped whole. An ID is remembered for at least period, and no request scans the entries.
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
