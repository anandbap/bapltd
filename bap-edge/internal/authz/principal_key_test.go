package authz

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readPrincipalFile(t *testing.T, dir, session string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "principals", sanitizeZSPKey(session)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPrincipalFileHoldsNoPrivateKey(t *testing.T) {
	dir := t.TempDir()
	first, kp, _, _, err := EnsureSessionPrincipal(dir, "key-a", "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	file := readPrincipalFile(t, dir, "key-a")
	if holdsPrivateKey([]byte(file)) || strings.Contains(file, hex.EncodeToString(kp.PrivateKey.Seed())) {
		t.Fatalf("principal file holds private key material: %s", file)
	}

	again, againKP, _, _, err := EnsureSessionPrincipal(dir, "key-a", "claude-code")
	if err != nil || again.Subject != first.Subject || !againKP.PrivateKey.Equal(kp.PrivateKey) {
		t.Fatalf("same session changed identity or key: %v %v", again, err)
	}
	_, otherKP, _, _, err := EnsureSessionPrincipal(dir, "key-b", "claude-code")
	if err != nil || otherKP.PrivateKey.Equal(kp.PrivateKey) {
		t.Fatalf("two sessions share a key: %v", err)
	}
}

// An older release stored the key. Loading keeps the subject, so live grants still match,
// and no key stays on disk, even for sessions that are not loaded again.
func TestPrincipalFromOlderReleaseIsScrubbed(t *testing.T) {
	dir := t.TempDir()
	svid, _, minter, secret, err := EnsureSessionPrincipal(dir, "legacy", "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	old := *svid
	oldKP := deriveAgentKeypair(secret, "some-other-random-key")
	minter.RebindKey(&old, oldKP)
	legacy := func(name string) {
		path := filepath.Join(dir, "principals", sanitizeZSPKey(name)+".json")
		if err := writePrincipal(path, persistedPrincipal{SVID: old}); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		data = []byte(strings.Replace(string(data), "{", `{"private_key_hex": "`+hex.EncodeToString(oldKP.PrivateKey)+`",`, 1))
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	legacy("legacy")
	legacy("abandoned")

	loaded, kp, _, _, err := EnsureSessionPrincipal(dir, "legacy", "claude-code")
	if err != nil || loaded.Subject != svid.Subject || loaded.PublicKeyHex != kp.PublicKeyHex() || minter.VerifyAgentSVID(loaded) != nil {
		t.Fatalf("legacy principal did not migrate: %+v %v", loaded, err)
	}
	if holdsPrivateKey([]byte(readPrincipalFile(t, dir, "legacy"))) {
		t.Fatal("loaded principal file still holds a private key")
	}
	if _, _, _, _, err := EnsureSessionPrincipal(dir, "brand-new", "claude-code"); err != nil {
		t.Fatal(err)
	}
	if holdsPrivateKey([]byte(readPrincipalFile(t, dir, "abandoned"))) {
		t.Fatal("abandoned principal file still holds a private key")
	}
}
