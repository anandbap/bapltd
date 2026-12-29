package policystore

import "bap-edge/internal/passkey"

// SignedApproverKeys are the passkeys that count on this machine. It reads only what the control
// plane signed: an unmanaged machine, or a cache that does not verify, has none, so that nothing can
// be approved by weakening the cache.
func (s *Store) SignedApproverKeys() []passkey.Key {
	if !s.Managed() {
		return nil
	}
	state, err := s.LoadState()
	if err != nil || !s.cachedStateVerifies(state) {
		return nil
	}
	return state.ApproverKeys
}
