package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"bap-controlplane/internal/passkey"
)

// How a person approves a held request. Typed codes are the default and are stored as "", so the
// signed bytes of a fleet that never changed it stay the same.
const (
	ApprovalModeTypedCode = "typed_code"
	ApprovalModePasskey   = "passkey"
)

var ErrApprovalMode = errors.New("approval_mode must be typed_code or passkey")

// SetApproverKeys tells the store where to find a person's passkeys for their bundle. The lookup
// must not call back into this store.
func (s *Store) SetApproverKeys(lookup func(user string) []passkey.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approverKeys = lookup
}

// SetApprovalMode changes it for the fleet and advances the policy version.
func (s *Store) SetApprovalMode(mode string) error {
	switch mode {
	case ApprovalModeTypedCode:
		mode = ""
	case ApprovalModePasskey:
	default:
		return ErrApprovalMode
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle.ApprovalMode = mode
	s.bumpLocked()
	return s.saveSettingsLocked()
}

// ApprovalMode returns the effective mode (never empty).
func (s *Store) ApprovalMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return effectiveApprovalMode(s.bundle.ApprovalMode)
}

func effectiveApprovalMode(stored string) string {
	if stored == "" {
		return ApprovalModeTypedCode
	}
	return stored
}

// withApprovers adds the syncing person's passkeys to b. Caller holds s.mu.
func (s *Store) withApprovers(b Bundle, user string) Bundle {
	b.ApproverKeys = nil
	if b.ApprovalMode == ApprovalModePasskey && user != "" && s.approverKeys != nil {
		b.ApproverKeys = s.approverKeys(user)
	}
	return b
}

// EncodeApproverKeys is the canonical, signed form: a JSON array sorted by credential ID. Keep in
// sync with bap-edge/internal/policystore.
func EncodeApproverKeys(keys []passkey.Key) string {
	if len(keys) == 0 {
		return ""
	}
	sorted := slices.Clone(keys)
	slices.SortFunc(sorted, func(a, b passkey.Key) int { return bytes.Compare(a.CredentialID, b.CredentialID) })
	data, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	return string(data)
}
