package policy

import (
	"path/filepath"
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

func TestModeDefaultsToTypedCode(t *testing.T) {
	s := approvalStore(t)
	b := s.Sync(SyncRequest{User: "dev@example.test"}).Bundle
	if s.ApprovalMode() != ApprovalModeTypedCode || b.ApprovalMode != "" || b.ApproverKeys != nil {
		t.Fatalf("%+v", b)
	}
	if strings.Contains(string(CanonicalBundlePayload(*b, "")), "approv") {
		t.Fatal("an untouched fleet's signed bytes changed")
	}
	if err := s.SetApprovalMode("retina"); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
}

func TestSyncSendsOnlyThisUsersKeys(t *testing.T) {
	s := approvalStore(t)
	if err := s.SetApprovalMode(ApprovalModePasskey); err != nil {
		t.Fatal(err)
	}
	b := s.Sync(SyncRequest{User: "dev@example.test"}).Bundle
	if len(b.ApproverKeys) != 2 || b.ApproverKeys[0].User != "dev@example.test" {
		t.Fatalf("%+v", b.ApproverKeys)
	}
	payload := string(CanonicalBundlePayload(*b, ""))
	if !strings.Contains(payload, "approval_mode=passkey\napprover_keys=[{\"user\":\"dev@example.test\",\"credential_id\":\"YQ==\"") {
		t.Fatal(payload)
	}
	if other := s.Sync(SyncRequest{}).Bundle; other.ApproverKeys != nil {
		t.Fatal("a caller with no user got keys")
	}
	// The keys can change without the version changing, so a passkey fleet is never just "current".
	again := s.Sync(SyncRequest{User: "dev@example.test", InstalledVersion: b.Version, InstalledDigest: b.Digest, InstalledKeyID: b.KeyID})
	if again.Directive != DirectiveUpdateRequired {
		t.Fatal(again.Directive)
	}
}

func TestModeSurvivesRestart(t *testing.T) {
	s := approvalStore(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := s.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if err := s.SetApprovalMode(ApprovalModePasskey); err != nil {
		t.Fatal(err)
	}
	restarted := approvalStore(t)
	if err := restarted.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	restarted.Update("forbid(principal, action, resource);", "", false)
	if restarted.ApprovalMode() != ApprovalModePasskey {
		t.Fatal(restarted.ApprovalMode())
	}
}
