package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bap-gateway/internal/jose"
)

// A gateway needs no setting to accept ML-DSA-65 grants: it verifies with whatever key the issuer
// publishes.
func TestGatewayVerifiesAnMLDSAGrant(t *testing.T) {
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	issuerKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Skipf("this build has no ML-DSA: %v", err)
	}
	jwk, err := jose.PublicJWK(issuerKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(jose.JWKS{Keys: []jose.JWK{jwk}})
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	pub, proofKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofJWK, err := jose.PublicJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jose.SignJSON(issuerKey, map[string]any{"typ": jose.TypAccessToken, "kid": jwk.Kid}, &jose.GrantToken{
		Iss: "https://pq.issuer.test", Aud: defaultAudience, Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(time.Minute).Unix(),
		Jti: "pq-grant", Sub: "agent",
		Cnf: &jose.Confirmation{JKT: proofJWK.Kid},
		BAP: &jose.BAPContext{Instance: "spiffe://test/host/h/agent/a/i-1", Assurance: "process"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := GatewayConfig{IssuerJWKS: path, Issuer: "https://pq.issuer.test"}
	r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	proof, err := jose.NewDPoP(proofKey, http.MethodGet, "http://"+r.Host+"/api/x", token, now)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	if _, err := verifyGrantRequest(cfg, r, token); err != nil {
		t.Fatalf("ML-DSA-65 grant refused: %v", err)
	}
}
