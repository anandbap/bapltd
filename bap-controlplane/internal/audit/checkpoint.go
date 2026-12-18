package audit

import "fmt"

// CheckpointSuffix returns immutable canonical links not yet durably committed.
func (s *Store) CheckpointSuffix(after int) ([]Event, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := s.baseIndex + len(s.events)
	if after < s.baseIndex || after > total {
		return nil, 0, fmt.Errorf("audit checkpoint frontier moved backwards")
	}
	return append([]Event(nil), s.events[after-s.baseIndex:]...), total, nil
}

func (s *Store) RestoreCheckpoint(events []Event) error {
	loaded := NewStore()
	loaded.maxInMemory = 0 // verify the entire restored chain before trimming
	for _, ev := range events {
		if ev.EventID == "" {
			return fmt.Errorf("audit checkpoint contains an unidentified event")
		}
		if _, ok := loaded.seenIDs[ev.EventID]; ok {
			return fmt.Errorf("audit checkpoint contains duplicate event IDs")
		}
		loaded.seenIDs[ev.EventID] = struct{}{}
		loaded.events = append(loaded.events, ev)
		loaded.lastHash = ev.EventHash
	}
	if valid, err := loaded.VerifyChain(); !valid {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events, s.seenIDs, s.lastHash = loaded.events, loaded.seenIDs, loaded.lastHash
	s.baseIndex, s.basePrevHash = 0, genesisHash
	s.verifiedCount, s.verifiedHash, s.integrityFailure = 0, "", nil
	if s.maxInMemory > 0 && len(s.events) > s.maxInMemory {
		s.evictLocked(len(s.events) - s.maxInMemory)
	}
	return nil
}
