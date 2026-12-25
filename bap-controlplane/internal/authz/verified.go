package authz

import (
	"crypto/sha256"
	"sync"
)

// verifiedCacheSize bounds each of the two generations.
const verifiedCacheSize = 10000

// verifiedSignatures remembers which exact tokens have had their signature checked, and by which
// key, so that one grant is not checked again at every step of issuing and using it. Only the
// signature is remembered: expiry, revocation and every other check still run each time. Only tokens
// that verified are kept, so a stranger cannot fill it.
type verifiedSignatures struct {
	mu                sync.Mutex
	current, previous map[[32]byte]string // sha256 of the token -> kid
}

func (v *verifiedSignatures) kid(token string) (string, bool) {
	key := sha256.Sum256([]byte(token))
	v.mu.Lock()
	defer v.mu.Unlock()
	if kid, ok := v.current[key]; ok {
		return kid, true
	}
	kid, ok := v.previous[key]
	return kid, ok
}

func (v *verifiedSignatures) remember(token, kid string) {
	key := sha256.Sum256([]byte(token))
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.current == nil || len(v.current) >= verifiedCacheSize {
		v.previous, v.current = v.current, map[[32]byte]string{}
	}
	v.current[key] = kid
}
