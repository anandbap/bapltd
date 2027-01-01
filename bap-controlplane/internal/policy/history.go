package policy

import (
	"errors"
	"slices"
	"time"
)

// maxHistory is how many published policies are kept to look at and restore.
const maxHistory = 100

var (
	ErrPolicyConflict = errors.New("the policy changed since it was loaded; reload and try again")
	ErrNoSuchVersion  = errors.New("that policy version is not kept")
)

// PastPolicy is one policy as it was published.
type PastPolicy struct {
	Version uint64    `json:"version"`
	Cedar   string    `json:"policy_cedar"`
	Schema  string    `json:"schema_json"`
	Digest  string    `json:"digest"`
	By      string    `json:"by"` // empty for the policy the server started with
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

// History lists the published policies, newest first.
func (s *Store) History() []PastPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := slices.Clone(s.history)
	slices.Reverse(out)
	return out
}

// recordLocked notes the current policy. A change nobody published is noted only when the text
// changed. The caller holds s.mu.
func (s *Store) recordLocked(by, reason string, at time.Time) {
	if n := len(s.history); by == "" && n > 0 && s.history[n-1].Digest == s.bundle.Digest {
		return
	}
	s.history = append(s.history, PastPolicy{Version: s.bundle.Version, Cedar: s.bundle.PolicyCedar,
		Schema: s.bundle.SchemaJSON, Digest: s.bundle.Digest, By: by, Reason: reason, At: at.UTC()})
	if extra := len(s.history) - maxHistory; extra > 0 {
		s.history = slices.Clone(s.history[extra:])
	}
}

// Publish replaces the policy and records who did it and why. With expected set, it refuses when
// the policy changed since the editor loaded it.
func (s *Store) Publish(cedarCode, schema string, killSwitch bool, expected *uint64, by, reason string, now time.Time) (Bundle, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if expected != nil && s.bundle.Version != *expected {
		return s.bundle, false
	}
	bundle := s.updateLocked(cedarCode, schema, killSwitch)
	s.recordLocked(by, reason, now)
	return bundle, true
}

// Restore publishes an earlier policy text as a new version. A fleet freeze stays as it is now:
// restoring a policy never lifts one.
func (s *Store) Restore(version, expected uint64, by, reason string, now time.Time) (Bundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle.Version != expected {
		return s.bundle, ErrPolicyConflict
	}
	for _, old := range s.history {
		if old.Version != version {
			continue
		}
		if check := ValidateCedar(old.Cedar, old.Schema); !check.Valid {
			return s.bundle, errors.New("that policy no longer passes validation")
		}
		bundle := s.updateLocked(old.Cedar, old.Schema, s.bundle.KillSwitch)
		s.recordLocked(by, reason, now)
		return bundle, nil
	}
	return s.bundle, ErrNoSuchVersion
}
