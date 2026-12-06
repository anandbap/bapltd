package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProtectedBackendForwardsOnlyAfterAuthorization(t *testing.T) {
	keepGatewayState(t)
	const serviceKey = "synthetic-backend-service-key-1234567890"
	backendCalls := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		if r.Header.Get("X-BAP-Backend-Token") != serviceKey || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("Signature") != "" || r.Header.Get("X-BAP-Admin-Token") != "" {
			t.Error("incorrect backend credential boundary")
		}
		if r.Header.Get("X-BAP-Verified-Workload") != "verified-A" || r.Header.Get("X-BAP-Verified-Grant") != "grant-A" {
			t.Error("unverified identity reached backend")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	controlplane := fakeControlPlane(t, func(form url.Values) map[string]any {
		if form.Get("bap_action") != "HTTP:GET" || form.Get("bap_resource") != "/orders/101/shipment-status?field=status" || form.Get("bap_request_digest") == "" {
			t.Error("actual operation was not bound")
		}
		return activeFor("grant-A", "verified-A", "app-A")
	})
	handler, err := protectedBackend(withIssuer(GatewayConfig{ControlPlane: controlplane.URL, UseConsume: true, BackendURL: backend.URL, BackendPrefix: "/orders/", BackendToken: serviceKey}))
	if err != nil {
		t.Fatal(err)
	}
	token := makeTestToken(TokenClaims{GrantID: "grant-A", Sub: "verified-A", AppID: "app-A", Action: "HTTP:GET", Resource: "/orders/101/shipment-status?field=status"}, tenantSecret)
	for _, signed := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/orders/101/shipment-status?field=status", nil)
		r.Header.Set("X-BAP-Verified-Workload", "forged")
		r.Header.Set("X-BAP-Verified-Grant", "forged")
		r.Header.Set("X-BAP-Admin-Token", "must-not-forward")
		authorize(r, token)
		if !signed {
			r.Header.Del("DPoP")
		}
		w := httptest.NewRecorder()
		handler(w, r)
		if !signed && (w.Code != 403 || backendCalls != 0) {
			t.Fatal("denied request reached backend")
		}
		if signed && (w.Code != http.StatusAccepted || backendCalls != 1) {
			t.Fatalf("backend result was not preserved: %d", w.Code)
		}
	}
}

func TestProtectedBackendRequiresExplicitServiceBoundary(t *testing.T) {
	for _, cfg := range []GatewayConfig{
		{BackendURL: "http://localhost", BackendPrefix: "/orders/"},
		{BackendURL: "http://user:pass@localhost", BackendPrefix: "/orders/", BackendToken: strings.Repeat("a", 32)},
		{BackendURL: "http://localhost", BackendPrefix: "/", BackendToken: strings.Repeat("a", 32)},
	} {
		if _, err := protectedBackend(cfg); err == nil {
			t.Fatal("unsafe backend configuration accepted")
		}
	}
}
