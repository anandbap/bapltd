package policy

import (
	"bytes"
	"encoding/json"
	"slices"

	"bap-controlplane/internal/passkey"
)

// SetApproverKeys tells the store where to find a person's passkeys for their bundle. The lookup
// must not call back into this store.
func (s *Store) SetApproverKeys(lookup func(user string) []passkey.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approverKeys = lookup
}

// sendsApproverKeys reports whether a sync for user carries their passkeys. Any Realm or Enclave
// level may ask for one. Caller holds s.mu.
func (s *Store) sendsApproverKeys(user string) bool {
	return user != "" && s.approverKeys != nil
}

// withApprovers adds the syncing person's passkeys to b. Caller holds s.mu.
func (s *Store) withApprovers(b Bundle, user string) Bundle {
	b.ApproverKeys = nil
	if s.sendsApproverKeys(user) {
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
