package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
)

// Envoy's HTTP ext_authz filter sends the check request to path_prefix + the path it will forward
// upstream, with the client's method. Those are what must be authorized. X-Original-* headers on such
// a request may have come from the client and must have no effect.
func TestEnvoyCheckAuthorizesTheForwardedRequest(t *testing.T) {
	t.Setenv("BAP_GATEWAY_TOKEN", "envoy-token")
	s, agent, _ := oauthFixture(t)
	agent.PermittedScopes = []string{"GET", "POST", "/orders/*"}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-envoy", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	check := func(method, checkPath, signedMethod, signedPath, resource string, extra map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		token, _, _, key := mintInstanceGrant(t, s, agent, nil, "sess-envoy", signedMethod, resource, nil)
		proof, err := jose.NewDPoP(key, signedMethod, "http://example.com"+signedPath, token, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, checkPath, nil)
		r.Header.Set("X-BAP-Gateway-Token", "envoy-token")
		r.Header.Set("Authorization", "DPoP "+token)
		r.Header.Set("DPoP", proof)
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	if w := check("GET", "/api/v1/auth/envoy/orders/1", "GET", "/orders/1", "/orders/1", nil); w.Code != http.StatusOK {
		t.Fatalf("a grant for the forwarded path must be allowed: %d %s", w.Code, w.Body.String())
	}
	// Grant and proof for /orders/1, request forwarded to /orders/2, client claims it is /orders/1.
	for _, header := range []string{"X-Original-Uri", "X-Forwarded-Uri"} {
		if w := check("GET", "/api/v1/auth/envoy/orders/2", "GET", "/orders/1", "/orders/1", map[string]string{header: "/orders/1"}); w.Code == http.StatusOK {
			t.Fatalf("%s from the client moved the decision to another path", header)
		}
	}
	// Grant and proof for GET, request forwarded as DELETE, client claims it is a GET.
	if w := check("DELETE", "/api/v1/auth/envoy/orders/1", "GET", "/orders/1", "/orders/1", map[string]string{"X-Original-Method": "GET"}); w.Code == http.StatusOK {
		t.Fatal("X-Original-Method from the client authorized a DELETE as a GET")
	}
	// A client cannot supply the body digest that admits a write either.
	if w := check("POST", "/api/v1/auth/envoy/orders/1", "POST", "/orders/1", "/orders/1", map[string]string{"X-BAP-Request-Digest": "sha256:anything"}); w.Code == http.StatusOK {
		t.Fatal("a write was authorized on a client-supplied request digest")
	}
	// The exact path remains the contract for an authenticated gateway that describes the request itself.
	if w := check("GET", "/api/v1/auth/envoy", "GET", "/orders/1", "/orders/1", map[string]string{"X-Original-Uri": "/orders/1"}); w.Code != http.StatusOK {
		t.Fatalf("gateway-described request: %d %s", w.Code, w.Body.String())
	}
}
