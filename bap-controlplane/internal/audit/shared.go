package audit

import "fmt"

// Rebase inserts the events other nodes committed after position committed. Events this node has
// accepted but not committed are chained again after them, or dropped when discard is set because
// their commit failed.
func (s *Store) Rebase(committed int, remote []Event, discard bool) error {
	s.mu.Lock()
	keep := committed - s.baseIndex
	if keep < 0 || keep > len(s.events) {
		s.mu.Unlock()
		return fmt.Errorf("audit frontier %d is outside the events held", committed)
	}
	pending := append([]Event(nil), s.events[keep:]...)
	for _, ev := range pending {
		delete(s.seenIDs, ev.EventID)
	}
	s.events = s.events[:keep]
	s.lastHash = s.basePrevHash
	if keep > 0 {
		s.lastHash = s.events[keep-1].EventHash
	}
	if s.verifiedCount > committed {
		s.verifiedCount, s.verifiedHash = s.baseIndex, s.basePrevHash
	}
	for _, ev := range remote {
		if ev.PreviousHash != s.lastHash || computeEventHash(ev) != ev.EventHash {
			s.mu.Unlock()
			return fmt.Errorf("audit chain from the database does not follow this node's chain")
		}
		s.events = append(s.events, ev)
		s.seenIDs[ev.EventID] = struct{}{}
		s.lastHash = ev.EventHash
	}
	s.mu.Unlock()
	if discard || len(pending) == 0 {
		return nil
	}
	_, err := s.IngestAccepted(pending)
	return err
}
