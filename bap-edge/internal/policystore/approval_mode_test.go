package policystore

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"

	"bap-edge/internal/passkey"
)

// signedWithKeys is a bundle carrying passkeys, signed the way the control plane signs it.
func signedWithKeys(cp *fakeCP, asset string) Bundle {
	cp.version++
	b := cp.bundleFor(asset)
	b.ApproverKeys = []passkey.Key{{User: "dev@example.test", CredentialID: []byte("a"), PublicKey: []byte("k"), RPID: "cp.example.test", Origin: "https://cp.example.test"}}
	payload := canonicalPayload(asset, b.Version, b.Digest, b.KillSwitch, b.StrictToolEnforcement, b.EnforcementTier, b.ZSPReadExempt, b.UpdatedAt)
	payload = append(payload, []byte("approver_keys="+encodeApproverKeys(b.ApproverKeys)+"\n")...)
	b.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(cp.priv, payload))
	return b
}

func TestApproverKeysAreCachedAndVerified(t *testing.T) {
	cp := newFakeCP(t)
	s := newManagedStore(t, cp, "asset-A")
	if err := s.Accept(signedWithKeys(cp, "asset-A")); err != nil {
		t.Fatal(err)
	}
	if keys := s.SignedApproverKeys(); len(keys) != 1 {
		t.Fatalf("%+v", keys)
	}
}

func TestTamperedApproverKeyIsRefused(t *testing.T) {
	cp := newFakeCP(t)
	s := newManagedStore(t, cp, "asset-A")
	b := signedWithKeys(cp, "asset-A")
	b.ApproverKeys[0].PublicKey = []byte("mine")
	if err := s.Accept(b); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("a swapped key was accepted: %v", err)
	}
}
