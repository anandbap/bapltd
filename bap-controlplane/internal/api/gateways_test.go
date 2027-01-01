package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
)

const (
	gatewayKeyA = "gateway-a-key-0123456789abcdef0123456789"
	gatewayKeyB = "gateway-b-key-0123456789abcdef0123456789"
)

func writeGateways(t *testing.T, gateways ...registeredGateway) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"gateways": gateways})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gateways.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAP_GATEWAYS_FILE", path)
}

func gatewayEntry(id, key string, resources ...string) registeredGateway {
	sum := sha256.Sum256([]byte(key))
	return registeredGateway{ID: id, KeySHA256: hex.EncodeToString(sum[:]), Resources: resources}
}

// gatewayFixture returns a server with a live session and one grant for the path /orders/1.
func gatewayFixture(t *testing.T) (s *Server, token, proof, audience string) {
	t.Helper()
	s, agent, _ := oauthFixture(t)
	agent.PermittedScopes = []string{"GET", "/orders/*"}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-gw", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	token, _, _, key := mintInstanceGrant(t, s, agent, nil, "sess-gw", "GET", "/orders/1", nil)
	proof, err := jose.NewDPoP(key, "GET", "http://example.com/orders/1", token, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	return s, token, proof, claims.Aud
}

func introspectAs(s *Server, gatewayKey, token string) (int, map[string]any) {
	r := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-BAP-Gateway-Token", gatewayKey)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestGatewayCannotUseGrantForAnotherAudience(t *testing.T) {
	s, token, _, audience := gatewayFixture(t)
	writeGateways(t, gatewayEntry("a", gatewayKeyA, audience), gatewayEntry("b", gatewayKeyB, "urn:bap:gateway:other"))

	if code, out := introspectAs(s, gatewayKeyA, token); code != http.StatusOK || out["active"] != true {
		t.Fatalf("its own gateway: %d %v", code, out)
	}
	if code, out := introspectAs(s, gatewayKeyB, token); code != http.StatusOK || out["active"] != false {
		t.Fatalf("another gateway: %d %v", code, out)
	}
}

func TestRevokedGatewayRefused(t *testing.T) {
	t.Setenv("BAP_GATEWAY_TOKEN", "the-old-shared-token-0123456789")
	s, token, _, audience := gatewayFixture(t)
	entry := gatewayEntry("a", gatewayKeyA, audience)
	entry.Revoked = true
	writeGateways(t, entry)

	if code, _ := introspectAs(s, gatewayKeyA, token); code != http.StatusForbidden {
		t.Fatalf("a revoked gateway: %d", code)
	}
	if code, _ := introspectAs(s, "the-old-shared-token-0123456789", token); code != http.StatusForbidden {
		t.Fatalf("the shared token beside a registry: %d", code)
	}
}

func TestAuditNamesTheGateway(t *testing.T) {
	s, token, proof, audience := gatewayFixture(t)
	writeGateways(t, gatewayEntry("payments", gatewayKeyA, audience))

	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/envoy/orders/1", nil)
	r.Header.Set("X-BAP-Gateway-Token", gatewayKeyA)
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("use: %d %s", w.Code, w.Body.String())
	}
	for _, ev := range s.auditStore.List(0) {
		if ev.Executable == "GatewayUse" && ev.AgentID == "payments" && ev.Decision == "ALLOW" {
			return
		}
	}
	t.Fatal("the log does not name the gateway that used the grant")
}
