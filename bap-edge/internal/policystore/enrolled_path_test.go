package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnrolledPolicyPath(t *testing.T) {
	store := New(t.TempDir())
	if path, err := store.EnrolledPolicyPath(); path != "" || err != nil {
		t.Fatalf("unenrolled: got %q, %v", path, err)
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	if err := store.PinKey(hex.EncodeToString(sum[:8]), base64.StdEncoding.EncodeToString(pub), "", ""); err != nil {
		t.Fatal(err)
	}
	// Enrolled, with an unsigned file where the signed rules should be.
	if err := os.WriteFile(filepath.Join(store.Directory(), "policy.cedar"), []byte("permit(principal, action, resource);"), 0600); err != nil {
		t.Fatal(err)
	}
	if path, err := store.EnrolledPolicyPath(); path != "" || !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("enrolled without signed rules: got %q, %v", path, err)
	}
}
