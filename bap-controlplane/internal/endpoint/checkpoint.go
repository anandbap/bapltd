package endpoint

import (
	"encoding/json"
	"time"
)

// MarshalCheckpoint saves the step-up challenges, so that any node can verify one and only once.
// Endpoint reports are not saved: nothing reads them back.
func (m *Manager) MarshalCheckpoint() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.challenges {
		if time.Now().After(c.ExpiresAt) {
			delete(m.challenges, id)
		}
	}
	return json.Marshal(m.challenges)
}

// RestoreCheckpoint replaces the challenges with the saved ones.
func (m *Manager) RestoreCheckpoint(raw []byte) error {
	challenges := map[string]*StepUpChallenge{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &challenges); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges = challenges
	return nil
}
