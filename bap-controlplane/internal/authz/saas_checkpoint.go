package authz

import (
	"encoding/json"
	"time"
)

// Bindings are kept a little past expiry, so that a late use is told "expired" rather than "not found".
const expiredBindingKept = time.Minute

// MarshalCheckpoint saves the bindings, so that every node enforces their use limits and revocations
// and they survive a restart. The exchange history is not saved: it holds the submitted tokens.
//
// shortcut: every commit writes all live bindings; give them their own rows if volume grows.
func (m *SaaSTokenManager) MarshalCheckpoint() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, b := range m.tokens {
		if time.Since(b.ExpiresAt) > expiredBindingKept {
			delete(m.tokens, id)
		}
	}
	return json.Marshal(m.tokens)
}

// RestoreCheckpoint replaces the bindings with the saved ones.
func (m *SaaSTokenManager) RestoreCheckpoint(raw []byte) error {
	tokens := map[string]*SaaSTokenBinding{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &tokens); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens = tokens
	return nil
}
