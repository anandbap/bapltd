package session

import (
	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

// ReplaceFromCheckpoint takes over the state another node committed. The checkpoint carries no event
// details, so the ones already held are kept and the new events are added.
func (s *Store) ReplaceFromCheckpoint(raw []byte, newer []audit.Event) error {
	s.mu.RLock()
	held := make(map[string][]audit.Event, len(s.sessions))
	for id, sess := range s.sessions {
		held[id] = sess.Events
	}
	s.mu.RUnlock()
	if err := s.RestoreCheckpoint(raw); err != nil {
		return err
	}
	s.mu.Lock()
	for id, sess := range s.sessions {
		sess.Events = held[id]
	}
	s.mu.Unlock()
	s.AddCommittedEvents(newer)
	return nil
}

// AddCommittedEvents takes over events another node recorded without changing anything else here.
func (s *Store) AddCommittedEvents(newer []audit.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, event := range newer {
		if sess := s.sessions[event.SessionID]; sess != nil {
			sess.Events = append(sess.Events, event)
		}
	}
	// Cached grants may have been spent or burned elsewhere; read them again when asked.
	if s.db != nil {
		s.zspGrants = make(map[string]*types.TaskGrant)
	}
}
