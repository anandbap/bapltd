package tenancy

import (
	"encoding/json"
	"errors"

	"bap-layers"
)

type checkpointState struct {
	Realm    string
	Nodes    map[string]Node
	Layers   map[string]layers.Layer
	Machines map[string]Membership
}

// MarshalCheckpoint writes the whole tree.
func (s *Store) MarshalCheckpoint() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(checkpointState{Realm: s.realm, Nodes: s.nodes, Layers: s.layers, Machines: s.machines})
}

// RestoreCheckpoint replaces the tree. An incomplete checkpoint changes nothing.
func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if _, ok := state.Nodes[state.Realm]; !ok || state.Layers == nil || state.Machines == nil {
		return errors.New("invalid tenancy checkpoint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.realm, s.nodes, s.layers, s.machines = state.Realm, state.Nodes, state.Layers, state.Machines
	return nil
}
