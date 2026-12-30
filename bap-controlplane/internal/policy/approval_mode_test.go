package policy

import (
	"strings"
	"testing"

	"bap-controlplane/internal/passkey"
)

func approvalStore(t *testing.T) *Store {
	t.Helper()
	s := NewStore("permit(principal, action, resource);", "")
	signer, err := LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetSigner(signer)
	s.SetApproverKeys(func(user string) []passkey.Key {
		return []passkey.Key{{User: user, CredentialID: []byte("b"), RPID: "cp.example.test"}, {User: user, CredentialID: []byte("a")}}
	})
	return s
}

// A Realm or Enclave level may ask for a passkey, so a person's keys always reach their machine.
func TestSyncSendsOnlyThisUsersKeys(t *testing.T) {
	s := approvalStore(t)
	b := s.Sync(SyncRequest{User: "dev@example.test"}).Bundle
	if len(b.ApproverKeys) != 2 || b.ApproverKeys[0].User != "dev@example.test" {
		t.Fatalf("%+v", b.ApproverKeys)
	}
	payload := string(CanonicalBundlePayload(*b, ""))
	if !strings.Contains(payload, "\napprover_keys=[{\"user\":\"dev@example.test\",\"credential_id\":\"YQ==\"") {
		t.Fatal(payload)
	}
	if other := s.Sync(SyncRequest{}).Bundle; other.ApproverKeys != nil {
		t.Fatal("a caller with no user got keys")
	}
	// A revoked key must leave the machine, and keys change without the version changing, so a sync
	// that carries them is never just "current".
	again := s.Sync(SyncRequest{User: "dev@example.test", InstalledVersion: b.Version, InstalledDigest: b.Digest, InstalledKeyID: b.KeyID})
	if again.Directive != DirectiveUpdateRequired {
		t.Fatal(again.Directive)
	}
}
