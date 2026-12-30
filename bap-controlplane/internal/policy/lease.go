package policy

import (
	"fmt"
	"time"
)

// MaxOfflineWindow is the longest a machine may keep deciding without reaching the control plane.
const MaxOfflineWindow = 4 * time.Hour

// SetMaxPolicyAge is deployment configuration, not a client preference. Zero means no lease and is
// for tests; the server refuses it.
func (s *Store) SetMaxPolicyAge(age time.Duration) error {
	if age != 0 && (age < time.Minute || age > MaxOfflineWindow) {
		return fmt.Errorf("policy max age must be between 1m and 4h")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxPolicyAge = age
	return nil
}

func (s *Store) PolicyLeaseRequired() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxPolicyAge > 0
}
