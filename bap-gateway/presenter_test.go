package main

import (
	"bap-gateway/internal/egress"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

var gatewayTestPrivate = ed25519.NewKeyFromSeed(make([]byte, 32)) // synthetic test key only
var gatewayTestPublic = base64.StdEncoding.EncodeToString(gatewayTestPrivate.Public().(ed25519.PublicKey))

func gatewayTestProof(token, action, resource, session, digest string) string {
	var claims TokenClaims
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &claims)
	}
	hash := sha256.Sum256([]byte(token))
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	p := presenterProof{"sha256:" + hex.EncodeToString(hash[:]), claims.InstanceID, action, resource, session, digest, hex.EncodeToString(nonce[:]), time.Now().Unix()}
	raw, _ := json.Marshal(p)
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(gatewayTestPrivate, []byte("bap.presenter.v1."+body)))
}

func addGatewayTestEgressProof(r *http.Request, token string) {
	target := r.Header.Get("X-BAP-Target-URL")
	if target == "" {
		target = r.URL.Query().Get("target")
	}
	if target == "" {
		target = r.URL.String()
	}
	extraction := egress.ExtractTenant(target, r.Method, r.Header)
	resource := extraction.CanonicalResource
	if resource == "" {
		resource = target
	}
	r.Header.Set("X-BAP-Presenter-Proof", gatewayTestProof(token, "HTTP:"+r.Method, resource, r.Header.Get("X-BAP-Session-ID"), ""))
}

func TestOfflinePresenterIsRequiredAndBound(t *testing.T) {
	claims := TokenClaims{GrantID: "presenter-offline", InstanceID: "test-instance", PresenterKey: gatewayTestPublic, Sub: "agent", AppID: "app", Action: "HTTP:GET", Resource: "/orders/101", Exp: time.Now().Add(time.Minute).Unix()}
	token := makeTestToken(claims, tenantSecret)
	cfg := GatewayConfig{SecretKey: tenantSecret}
	proof := gatewayTestProof(token, "HTTP:GET", "/orders/101", "", "")
	for _, tc := range []struct{ proof, resource string }{{"", "/orders/101"}, {proof, "/orders/102"}, {proof + "x", "/orders/101"}} {
		if valid, _, _ := validateGrantWithDetails(cfg, token, "HTTP:GET", tc.resource, "", "", tc.proof); valid {
			t.Fatal("unbound presenter was accepted")
		}
	}
	if valid, _, err := validateGrantWithDetails(cfg, token, "HTTP:GET", "/orders/101", "", "", proof); !valid {
		t.Fatalf("legitimate presenter: %v", err)
	}
}

func BenchmarkOfflinePresenterVerification(b *testing.B) {
	claims := TokenClaims{InstanceID: "test-instance", PresenterKey: gatewayTestPublic}
	token := "synthetic-token"
	proof := gatewayTestProofWithInstance(token, claims.InstanceID)
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if err := verifyOfflinePresenter(&claims, token, proof, "GET", "/orders/101", "", ""); err != nil {
			b.Fatal(err)
		}
	}
}

func gatewayTestProofWithInstance(token, instance string) string {
	hash := sha256.Sum256([]byte(token))
	p := presenterProof{"sha256:" + hex.EncodeToString(hash[:]), instance, "GET", "/orders/101", "", "", "synthetic-nonce-123456", time.Now().Unix()}
	raw, _ := json.Marshal(p)
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(gatewayTestPrivate, []byte("bap.presenter.v1."+body)))
}
