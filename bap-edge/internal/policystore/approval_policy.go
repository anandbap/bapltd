package policystore

import "bap-edge/internal/passkey"

// ApprovalPolicy is how a person approves on this machine, and whose passkeys count. It reads only
// what the control plane signed. An enrolled machine whose cache does not verify gets passkey mode
// with no keys, so that nothing can be approved by weakening the cache.
func (s *Store) ApprovalPolicy() (mode string, keys []passkey.Key) {
	if !s.Managed() {
		return "", nil
	}
	state, err := s.LoadState()
	if err != nil || !s.cachedStateVerifies(state) {
		return "passkey", nil
	}
	return state.ApprovalMode, state.ApproverKeys
}
