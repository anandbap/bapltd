package intent

import (
	"encoding/json"
	"fmt"
)

// MarshalCheckpoint saves the attestations, so that they survive a restart and reach other nodes.
// The signing key is not part of it.
func (m *IntentManager) MarshalCheckpoint() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return json.Marshal(m.attestations)
}

// RestoreCheckpoint replaces the attestations with the saved ones.
func (m *IntentManager) RestoreCheckpoint(raw []byte) error {
	var attestations map[string]*IntentAttestation
	if err := json.Unmarshal(raw, &attestations); err != nil {
		return err
	}
	if attestations == nil {
		return fmt.Errorf("invalid intent checkpoint")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attestations = attestations
	return nil
}
