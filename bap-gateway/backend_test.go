package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProtectedBackendForwardsOnlyAfterAuthorization(t *testing.T) {
	keepGatewayState(t)
	const serviceKey = "synthetic-backend-service-key-1234567890"
	backendCalls := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		if r.Header.Get("X-BAP-Backend-Token") != serviceKey || r.Header.Get("Authorization") != "" || r.Header.Get("X-BAP-Presenter-Proof") != "" || r.Header.Get("X-BAP-Admin-Token") != "" {
			t.Error("incorrect backend credential boundary")
		}
		if r.Header.Get("X-BAP-Verified-Workload") != "verified-A" || r.Header.Get("X-BAP-Verified-Grant") != "grant-A" {
			t.Error("unverified identity reached backend")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	controlplane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/grants/consume" {
			w.WriteHeader(404)
			return
		}
		var request map[string]string
		_ = json.NewDecoder(r.Body).Decode(&request)
		if request["presenter_proof"] != "signed-proof" {
			w.WriteHeader(403)
			return
		}
		if request["action"] != "HTTP:GET" || request["resource"] != "/orders/101/shipment-status?field=status" || request["request_digest"] == "" {
			t.Error("actual operation was not bound")
		}
		writeJSON(w, 200, map[string]any{"consumed": true, "grant_id": "grant-A", "agent_id": "verified-A", "app_id": "app-A"})
	}))
	defer controlplane.Close()
	handler, err := protectedBackend(GatewayConfig{ControlPlane: controlplane.URL, UseConsume: true, BackendURL: backend.URL, BackendPrefix: "/orders/", BackendToken: serviceKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, signed := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/orders/101/shipment-status?field=status", nil)
		r.Header.Set("Authorization", "Bearer synthetic-grant")
		r.Header.Set("X-BAP-Verified-Workload", "forged")
		r.Header.Set("X-BAP-Verified-Grant", "forged")
		r.Header.Set("X-BAP-Admin-Token", "must-not-forward")
		if signed {
			r.Header.Set("X-BAP-Presenter-Proof", "signed-proof")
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
