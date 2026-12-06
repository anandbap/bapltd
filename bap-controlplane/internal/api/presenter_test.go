package api

import (
	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/types"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func testPresenterKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), priv
}

// testUseHTU is the request URI the test DPoP proofs are bound to.
const testUseHTU = "https://gw.test/use"

func testDPoP(t *testing.T, key ed25519.PrivateKey, token string) string {
	t.Helper()
	proof, err := authz.SignDPoP(key, http.MethodPost, testUseHTU, token)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// testUse asks the control plane to authorize and spend one use of a grant,
// as a gateway does (RFC 7662 introspection with bap_use). An inactive
// result is returned as HTTP 403 so tests read like a resource refusal.
func testUse(h http.Handler, headers map[string]string, proof, token, action, resource, session, digest string) *httptest.ResponseRecorder {
	form := url.Values{"token": {token}, "bap_use": {"true"}, "bap_dpop": {proof}, "bap_htm": {http.MethodPost},
		"bap_htu": {testUseHTU}, "bap_action": {action}, "bap_resource": {resource}, "bap_session_id": {session}}
	if digest != "" {
		form.Set("bap_request_digest", digest)
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		return w
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if active, _ := out["active"].(bool); !active {
		denied := httptest.NewRecorder()
		denied.WriteHeader(http.StatusForbidden)
		_, _ = denied.Body.Write(w.Body.Bytes())
		return denied
	}
	return w
}

func testRandomID(t *testing.T) string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func TestResourceAccessRequiresBoundPresenter(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("presenter-admin", true)
	key, priv := testPresenterKey(t)
	_, wrong := testPresenterKey(t)
	pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "presenter", AgentName: "A", PermittedScopes: []string{"GET", "/orders/101/shipment-status"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.registry.Enroll(pending.AgentID, "hash", key, "fixture", "windows", "amd64", "instance-A")
	if err != nil {
		t.Fatal(err)
	}
	token, _, _, err := s.minter.MintWithDetails(agent, "hash", nil, "session-A", "GET", "/orders/101/shipment-status", &types.GrantConstraints{MaxUses: 2}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	call := func(proof, resource, session string) *httptest.ResponseRecorder {
		return testUse(s.Handler(), map[string]string{"Authorization": "Bearer presenter-admin"}, proof, token, "GET", resource, session, "")
	}
	resource := "/orders/101/shipment-status"
	proof := testDPoP(t, priv, token)
	otherToken, _, _, _ := s.minter.MintWithDetails(agent, "hash", nil, "session-A", "GET", resource, nil, "v1")
	for _, tc := range []struct{ name, proof, resource, session string }{
		{"missing", "", resource, "session-A"},
		{"wrong key", testDPoP(t, wrong, token), resource, "session-A"},
		{"proof for another grant", testDPoP(t, priv, otherToken), resource, "session-A"},
		{"changed resource", testDPoP(t, priv, token), resource + "/private", "session-A"},
		{"wrong session", testDPoP(t, priv, token), resource, "session-B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := call(tc.proof, tc.resource, tc.session); w.Code != 403 {
				t.Fatalf("status=%d %s", w.Code, w.Body.String())
			}
		})
	}
	if w := call(proof, resource, "session-A"); w.Code != 200 {
		t.Fatalf("legitimate use: %d %s", w.Code, w.Body.String())
	}
	if w := call(proof, resource, "session-A"); w.Code != 403 {
		t.Fatal("replayed proof spent another use")
	}
	if w := call(testDPoP(t, priv, token), resource, "session-A"); w.Code != 200 {
		t.Fatalf("fresh bounded use: %d %s", w.Code, w.Body.String())
	}
}

func TestFinancialBackendRejectsDirectCaller(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("backend-admin", true)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/financial-records", nil)
	r.Header.Set("X-BAP-Verified-Workload", "forged")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("direct backend returned %d", w.Code)
	}
}
