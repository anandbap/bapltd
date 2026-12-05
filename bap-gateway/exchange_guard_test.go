package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"bap-gateway/internal/tokenexchange"
)

const exchangeResource = "credential://railway/staging"

func exchange(handler http.HandlerFunc, token, service, env string) (int, string) {
	body, _ := json.Marshal(TokenExchangeRequest{Service: service, TargetEnv: env, TaskID: "task", GrantToken: token})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/exchange", strings.NewReader(string(body)))
	r.Header.Set("X-BAP-Presenter-Proof", gatewayTestProof(token, credentialExchangeAction, "credential://"+strings.ToLower(service)+"/"+strings.ToLower(env), "", ""))
	w := httptest.NewRecorder()
	handler(w, r)
	return w.Code, w.Body.String()
}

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

func TestExchangeVerifiesTheGrantOffline(t *testing.T) {
	keepGatewayState(t)
	cfg := GatewayConfig{SecretKey: tenantSecret}
	handler := handleTokenExchange(cfg, tokenexchange.NewTokenExchangeGateway(cfg.SecretKey))
	grant := func(change func(*TokenClaims)) TokenClaims {
		claims := TokenClaims{GrantID: "grant-exchange", Sub: "agent", AppID: "app", Action: credentialExchangeAction,
			Resource: exchangeResource, Exp: time.Now().Add(time.Minute).Unix()}
		change(&claims)
		return claims
	}
	good := makeTestToken(grant(func(*TokenClaims) {}), tenantSecret)

	for name, token := range map[string]string{
		"any string":       "grant-made-up-1234",
		"another key":      makeTestToken(grant(func(*TokenClaims) {}), "some-other-signing-secret-32-byte"),
		"expired":          makeTestToken(grant(func(c *TokenClaims) { c.Exp = time.Now().Add(-time.Minute).Unix() }), tenantSecret),
		"workstation":      makeTestToken(grant(func(c *TokenClaims) { c.TokenUse = "workstation" }), tenantSecret),
		"another action":   makeTestToken(grant(func(c *TokenClaims) { c.Action = "financial.records.read" }), tenantSecret),
		"another resource": makeTestToken(grant(func(c *TokenClaims) { c.Resource = "credential://railway/production" }), tenantSecret),
	} {
		if code, body := exchange(handler, token, "railway", "staging"); code != 403 || strings.Contains(body, "jit-") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}

	// Requests that cannot be brokered leave the grant unused.
	if code, body := exchange(handler, good, "unlisted-service", "staging"); code != 403 || !strings.Contains(body, "UnapprovedService") {
		t.Errorf("unlisted service: %d %s", code, body)
	}
	for _, env := range []string{"", "staging/../production", "*"} {
		if code, body := exchange(handler, good, "railway", env); code != 400 {
			t.Errorf("environment %q: %d %s", env, code, body)
		}
	}

	code, body := exchange(handler, good, "Railway", "Staging")
	if code != 200 || !strings.Contains(body, "jit-railway-staging-") || strings.Contains(body, good) {
		t.Fatalf("granted exchange: %d %s", code, body)
	}
	if code, body := exchange(handler, good, "railway", "staging"); code != 401 || !strings.Contains(body, "GrantAlreadyBurned") {
		t.Fatalf("replay: %d %s", code, body)
	}
}

func TestExchangeConsumesTheGrantCentrally(t *testing.T) {
	keepGatewayState(t)
	var asked []map[string]string
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/grants/consume" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		asked = append(asked, payload)
		if payload["token"] != "issued-grant" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Grant consumption failed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"consumed": true, "grant_id": "grant-1", "agent_id": "agent", "app_id": "app"})
	}))
	t.Cleanup(controlPlane.Close)
	cfg := GatewayConfig{ControlPlane: controlPlane.URL, UseConsume: true}
	handler := handleTokenExchange(cfg, tokenexchange.NewTokenExchangeGateway(""))

	if code, body := exchange(handler, "grant-made-up-1234", "railway", "staging"); code != 403 || strings.Contains(body, "jit-") {
		t.Fatalf("made-up grant: %d %s", code, body)
	}
	if code, body := exchange(handler, "issued-grant", "railway", "staging"); code != 200 {
		t.Fatalf("issued grant: %d %s", code, body)
	}
	if len(asked) != 2 {
		t.Fatalf("consume requests: %v", asked)
	}
	for _, payload := range asked {
		if payload["action"] != credentialExchangeAction || payload["resource"] != exchangeResource || payload["request_digest"] == "" {
			t.Errorf("consume request: %v", payload)
		}
	}
}
