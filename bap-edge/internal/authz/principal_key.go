package authz

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"bap-edge/internal/identity"
)

// deriveAgentKeypair recomputes a session's signing key from the workstation secret, so no
// private key is ever written to disk. This does not hide the key from code running as the
// same user: whoever can read the workstation secret can derive it, and could already mint
// any local identity with that secret.
func deriveAgentKeypair(pepSecret, sessionID string) *identity.AgentKeypair {
	mac := hmac.New(sha256.New, []byte(pepSecret))
	mac.Write([]byte("bap-agent-key\x00" + sessionID))
	private := ed25519.NewKeyFromSeed(mac.Sum(nil))
	return &identity.AgentKeypair{PublicKey: private.Public().(ed25519.PublicKey), PrivateKey: private}
}

// holdsPrivateKey reports whether a principal file was written by an older release, which
// stored the private key in it.
func holdsPrivateKey(principalFile []byte) bool {
	return strings.Contains(string(principalFile), `"private_key_hex"`)
}

func writePrincipal(path string, pp persistedPrincipal) error {
	encoded, err := json.MarshalIndent(pp, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, encoded, 0600)
}

// scrubPrincipalKeys removes private keys that older releases left behind, including in the
// files of sessions that will never be loaded again. Best effort.
func scrubPrincipalKeys(principalsDir string) {
	paths, _ := filepath.Glob(filepath.Join(principalsDir, "*.json"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil || !holdsPrivateKey(data) {
			continue
		}
		var pp persistedPrincipal
		if json.Unmarshal(data, &pp) == nil {
			_ = writePrincipal(path, pp)
		}
	}
}
