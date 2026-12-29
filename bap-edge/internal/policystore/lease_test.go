package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// expiredStore is an enrolled store whose offline window has run out, and the server it enrolled
// with, which answers a sync with a fresh window.
func expiredStore(t *testing.T) (*Store, *httptest.Server) {
	t.Helper()
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	signed := func(until time.Time) Bundle {
		b := Bundle{Version: 1, PolicyCedar: "permit(principal, action, resource);", AssetID: "asset-test", SigAlg: "ed25519", KeyID: "key-test", ValidUntil: until.UTC().Format(time.RFC3339)}
		b.Digest = ComputeDigest(b.PolicyCedar, "")
		payload := canonicalPayload(b.AssetID, b.Version, b.Digest, false, false, "", false, "", nil...)
		payload = append(payload, []byte("valid_until="+b.ValidUntil+"\n")...)
		b.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload))
		return b
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"directive": "UPDATE_REQUIRED", "bundle": signed(time.Now().Add(10 * time.Minute))})
	}))
	t.Cleanup(srv.Close)
	store := New(t.TempDir())
	if err := store.PinEnrollment("key-test", base64.StdEncoding.EncodeToString(pub), "asset-test", srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := store.Accept(signed(time.Now().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	return store, srv
}

// No sign-in happens here: the machine renews with what it already holds.
func TestExpiredLeaseRenewsWhenServerAnswers(t *testing.T) {
	store, _ := expiredStore(t)
	if _, _, _, err := store.CurrentOrRenew("", time.Second); err != nil {
		t.Fatalf("not renewed: %v", err)
	}
}

func TestExpiredLeaseDeniesWhenServerIsDown(t *testing.T) {
	store, srv := expiredStore(t)
	srv.Close()
	if _, _, _, err := store.CurrentOrRenew("", time.Second); !errors.Is(err, ErrPolicyExpired) {
		t.Fatalf("expired authority accepted: %v", err)
	}
}

func TestSignedLeaseCannotBeExtendedLocally(t *testing.T) {
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	store := New(t.TempDir())
	if err := store.PinEnrollment("key-test", base64.StdEncoding.EncodeToString(pub), "asset-test", ""); err != nil {
		t.Fatal(err)
	}
	b := Bundle{Version: 1, PolicyCedar: "permit(principal, action, resource);", AssetID: "asset-test", SigAlg: "ed25519", KeyID: "key-test", ValidUntil: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}
	b.Digest = ComputeDigest(b.PolicyCedar, "")
	payload := canonicalPayload(b.AssetID, b.Version, b.Digest, false, false, "", false, "", nil...)
	payload = append(payload, []byte("valid_until="+b.ValidUntil+"\n")...)
	b.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload))
	if err := store.Accept(b); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.Current(); !errors.Is(err, ErrPolicyExpired) {
		t.Fatalf("expired authority accepted: %v", err)
	}
	b.ValidUntil = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := store.Accept(b); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("unsigned lease extension accepted: %v", err)
	}
}
