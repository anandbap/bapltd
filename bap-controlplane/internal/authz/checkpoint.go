package authz

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

func (s *TokenMinter) CheckpointIdentity() string {
	return fmt.Sprintf("%x", sha256.Sum256(s.legacySecret))
}

// Checkpoint excludes signing material. On a single node execution-grant epochs intentionally change
// on restart. Nodes that share a database also share the epoch, because use counts and lineage are
// then stored (see shared.go).
type checkpointState struct {
	Revoked       map[string]string
	Workstations  map[string]string
	Epoch         string `json:",omitempty"`
	NextStatusIdx int    `json:",omitempty"`
}

func (s *TokenMinter) MarshalCheckpoint() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := checkpointState{
		Revoked:      s.revokedGrants,
		Workstations: s.workstationGrants,
	}
	if s.shared != nil {
		// Not the status list counter: it changes with every grant, and the database holds it.
		state.Epoch = s.authorityEpoch
	}
	return json.Marshal(state)
}

func (s *TokenMinter) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Revoked == nil {
		return fmt.Errorf("invalid authz checkpoint: missing Revoked")
	}
	if state.Workstations == nil {
		return fmt.Errorf("invalid authz checkpoint: missing Workstations")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedGrants = state.Revoked
	s.revocations++
	s.statusCache = nil
	s.workstationGrants = state.Workstations
	if s.shared != nil && state.Epoch != "" {
		// Written only when it differs, which is once at startup: readers take no lock.
		if s.authorityEpoch != state.Epoch {
			s.authorityEpoch = state.Epoch
		}
		// Written by earlier versions. Never lowered.
		s.nextStatusIdx = max(s.nextStatusIdx, state.NextStatusIdx)
	}

	return nil
}
