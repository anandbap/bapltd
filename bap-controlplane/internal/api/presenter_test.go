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

func testPresenterProof(t *testing.T, key ed25519.PrivateKey, token, instance, action, resource, session, digest string) string {
	t.Helper()
	proof, err := authz.SignPresenterProof(key, token, instance, action, resource, session, digest, "nonce-"+testRandomID(t))
	if err != nil {
		t.Fatal(err)
	}
	return proof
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
		body, _ := json.Marshal(map[string]string{"token": token, "presenter_proof": proof, "action": "GET", "resource": resource, "session_id": session})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/grants/consume", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer presenter-admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	resource := "/orders/101/shipment-status"
	proof := testPresenterProof(t, priv, token, "instance-A", "GET", resource, "session-A", "")
	for _, tc := range []struct{ name, proof, resource, session string }{
		{"missing", "", resource, "session-A"},
		{"wrong key", testPresenterProof(t, wrong, token, "instance-A", "GET", resource, "session-A", ""), resource, "session-A"},
		{"changed resource", proof, resource + "/private", "session-A"},
		{"missing session", proof, resource, ""},
		{"wrong session", proof, resource, "session-B"},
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
	if w := call(testPresenterProof(t, priv, token, "instance-A", "GET", resource, "session-A", ""), resource, "session-A"); w.Code != 200 {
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
