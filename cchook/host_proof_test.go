package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostProofOnlyForTheEnrolledKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", dir)
	b64 := base64.RawURLEncoding.EncodeToString
	seed := []byte(strings.Repeat("k", ed25519.SeedSize))
	key := ed25519.NewKeyFromSeed(seed)
	raw, _ := json.Marshal(map[string]string{"kty": "OKP", "crv": "Ed25519", "d": b64(seed)})
	if err := os.WriteFile(filepath.Join(dir, "proof_key.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	thumb := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + b64(key.Public().(ed25519.PublicKey)) + `"}`))
	bound := func(jkt string) string {
		return "h." + b64([]byte(`{"cnf":{"jkt":"`+jkt+`"}}`)) + ".s"
	}
	target, _ := url.Parse("https://control.test/api/v1/sessions/prompt?x=1")

	h := http.Header{}
	if err := setHostProof(h, "POST", target, bound(b64(thumb[:]))); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h.Get(hostProofHeader), ".")
	if len(parts) != 3 {
		t.Fatalf("no proof: %q", h.Get(hostProofHeader))
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("proof is not signed by the enrolled key")
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if !strings.Contains(string(claims), `"htu":"https://control.test/api/v1/sessions/prompt"`) {
		t.Fatalf("unexpected claims %s", claims)
	}

	for _, token := range []string{bound("another-key"), "opaque", "h." + b64([]byte(`{}`)) + ".s"} {
		h := http.Header{}
		if err := setHostProof(h, "POST", target, token); err != nil || h.Get(hostProofHeader) != "" {
			t.Fatalf("signed for %q: %v", token, err)
		}
	}
}
