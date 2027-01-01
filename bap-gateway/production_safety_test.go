package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProductionGatewayRefusesPlainHTTP(t *testing.T) {
	if _, err := gatewayStartupTransport("", "", "", "", "urn:test:g1", "https://gw.test", false); err == nil {
		t.Fatal("plaintext wildcard listener accepted")
	}
	if _, err := gatewayStartupTransport("", "", "", "127.0.0.1", "urn:test:g1", "http://127.0.0.1", false); err != nil {
		t.Fatal(err)
	}
}

func TestDevelopmentGatewayRelaxesOnlyTLS(t *testing.T) {
	if _, err := gatewayStartupTransport("", "", "", "", "urn:test:g1", "http://gateway:8081", true); err != nil {
		t.Fatal(err)
	}
	if _, err := gatewayStartupTransport("", "", "", "", defaultAudience, "http://gateway:8081", true); err == nil {
		t.Fatal("development mode accepted the shared audience")
	}
	if _, err := gatewayStartupTransport("", "", "", "", "urn:test:g1", "", true); err == nil {
		t.Fatal("development mode accepted a missing public URL")
	}
}

func TestProductionGatewayRefusesDefaultAudience(t *testing.T) {
	for _, audience := range []string{"", defaultAudience} {
		if _, err := gatewayStartupTransport("", "cert", "key", "", audience, "https://gw.test", false); err == nil {
			t.Errorf("accepted audience %q", audience)
		}
	}
}

func TestProductionGatewayRefusesMissingPublicURL(t *testing.T) {
	if _, err := gatewayStartupTransport("", "cert", "key", "", "urn:test:g1", "", false); err == nil {
		t.Fatal("accepted missing public URL")
	}
}

func TestDemoRoutesOffByDefault(t *testing.T) {
	mux := http.NewServeMux()
	registerGatewayDemoRoutes(mux, GatewayConfig{})
	for _, path := range []string{"/api/v1/financial-records", "/api/v1/core-banking/accounts"} {
		if _, pattern := mux.Handler(httptest.NewRequest("GET", path, nil)); pattern != "" {
			t.Errorf("demo route %s enabled", pattern)
		}
	}
}

func auditedEgress(t *testing.T, next http.HandlerFunc) int {
	t.Helper()
	tok := makeTestToken(TokenClaims{GrantID: fmt.Sprintf("audit-%d", tenantGrants.Add(1)), Sub: "agent", AppID: "app",
		Scopes: []string{"*"}, Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret)
	r := httptest.NewRequest("POST", "/api/v1/egress/proxy", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("X-BAP-Target-URL", "https://api.github.com/repos/corp-org/repo/pulls")
	authorize(r, tok)
	w := httptest.NewRecorder()
	pepEgressGuard(withIssuer(GatewayConfig{SecretKey: tenantSecret}), next)(w, r)
	return w.Code
}

func TestCallRefusedWhenAuditWriteFails(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("BAP_STATE_DIR", dir)
	old := legacyAudit
	t.Cleanup(func() { legacyAudit = old })
	legacyAudit = dir
	if err := os.Mkdir(filepath.Join(dir, "audit.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	called := false
	code := auditedEgress(t, func(http.ResponseWriter, *http.Request) { called = true })
	if called || code < 500 {
		t.Fatalf("audit unavailable: called=%v, HTTP %d", called, code)
	}
}

func TestEgressAuditRecordsRealStatus(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", dir)
	if code := auditedEgress(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }); code != 502 {
		t.Fatalf("expected downstream 502, got %d", code)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"exit_code":502`)) || bytes.Contains(data, []byte("HTTP 200")) {
		t.Fatal("audit failed to record the actual upstream failure")
	}
}
