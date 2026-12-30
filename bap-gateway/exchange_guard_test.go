package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// keepGatewayState keeps audit files out of the user's state directory. The audit goroutine may
// write after the test, so removal is best effort.
func keepGatewayState(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "gateway-exchange-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("BAP_STATE_DIR", dir)
}

func TestCredentialExchangeIsRefused(t *testing.T) {
	keepGatewayState(t)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/exchange",
		strings.NewReader(`{"service":"aws","target_env":"staging","grant_token":"any"}`))
	w := httptest.NewRecorder()
	handleCredentialExchange(GatewayConfig{})(w, r)
	if w.Code != http.StatusNotImplemented || strings.Contains(w.Body.String(), "credential\":") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
