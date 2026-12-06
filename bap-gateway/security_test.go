package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConsumeModeNeverFallsBackWhenControlPlaneUnavailable(t *testing.T) {
	token := func() string {
		return makeTestToken(TokenClaims{GrantID: "grant-cp-down", Sub: "agent", AppID: "app", Scopes: []string{"*"}}, tenantSecret)
	}
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusInternalServerError} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"invalid":"response"}`))
		}))
		cfg := withIssuer(GatewayConfig{ControlPlane: server.URL, UseConsume: true, SecretKey: "test"})
		ok, _, err := present(cfg, token(), "financial.records.read", "/api/v1/financial-records")
		server.Close()
		if ok || err == nil {
			t.Fatalf("status %d allowed fallback", status)
		}
	}
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	ok, _, err := present(withIssuer(GatewayConfig{ControlPlane: server.URL, UseConsume: true}), token(), "financial.records.read", "/api/v1/financial-records")
	if ok || err == nil {
		t.Fatal("connection failure allowed fallback")
	}
}
