package proofkey

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/jose"
)

func TestKeyIsCreatedOnceAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), fileName)
	first, err := loadOrCreateAt(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadOrCreateAt(path)
	if err != nil || !first.Equal(again) {
		t.Fatalf("key changed on reload: %v", err)
	}
	// A damaged key is reported, never silently replaced.
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAt(path); err == nil {
		t.Fatal("malformed key replaced")
	}
}

func TestHeadersVerifyAsTheGatewayChecksThem(t *testing.T) {
	key, err := loadOrCreateAt(filepath.Join(t.TempDir(), fileName))
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://gw.test/api/v1/egress/proxy"
	body := []byte(`{"amount":10}`)
	now := time.Now()
	out, err := Headers(key, "POST", uri, "the-grant", body, map[string]string{"X-BAP-Target-URL": "https://api.github.com/x"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if out["Authorization"] != "DPoP the-grant" {
		t.Fatalf("authorization = %q", out["Authorization"])
	}
	if _, err := jose.VerifyDPoP(out["DPoP"], "POST", uri, "the-grant", JKT(key), now, time.Minute); err != nil {
		t.Fatalf("DPoP: %v", err)
	}
	h := http.Header{}
	for k, v := range out {
		h.Set(k, v)
	}
	h.Set("X-BAP-Target-URL", "https://api.github.com/x")
	if err := jose.CheckContentDigest(h.Get("Content-Digest"), body); err != nil {
		t.Fatal(err)
	}
	required := []string{"@method", "@target-uri", "authorization", "content-digest", "x-bap-target-url"}
	if _, err := jose.VerifyRequest(key.Public(), "POST", uri, h, required, now, time.Minute); err != nil {
		t.Fatalf("signature: %v", err)
	}
	h.Set("X-BAP-Target-URL", "https://attacker.example")
	if _, err := jose.VerifyRequest(key.Public(), "POST", uri, h, required, now, time.Minute); err == nil {
		t.Fatal("changed destination still verifies")
	}
}
