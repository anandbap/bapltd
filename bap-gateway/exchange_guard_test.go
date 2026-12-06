package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	authorize(r, token)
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
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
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
	if code, body := exchange(handler, good, "railway", "staging"); code != 401 || !strings.Contains(body, "replay") {
		t.Fatalf("replay: %d %s", code, body)
	}
}

func TestExchangeConsumesTheGrantCentrally(t *testing.T) {
	keepGatewayState(t)
	issued := makeTestToken(TokenClaims{GrantID: "grant-1", Sub: "agent", AppID: "app", Action: credentialExchangeAction, Resource: exchangeResource}, tenantSecret)
	other := makeTestToken(TokenClaims{GrantID: "grant-2", Sub: "agent", AppID: "app", Action: credentialExchangeAction, Resource: exchangeResource}, tenantSecret)
	var asked []url.Values
	controlPlane := fakeControlPlane(t, func(form url.Values) map[string]any {
		asked = append(asked, form)
		if form.Get("token") != issued {
			return map[string]any{"active": false, "bap_reason": "grant already used"}
		}
		return activeFor("grant-1", "agent", "app")
	})
	cfg := withIssuer(GatewayConfig{ControlPlane: controlPlane.URL, UseConsume: true})
	handler := handleTokenExchange(cfg, tokenexchange.NewTokenExchangeGateway(""))

	if code, body := exchange(handler, "grant-made-up-1234", "railway", "staging"); code != 403 || strings.Contains(body, "jit-") {
		t.Fatalf("made-up grant: %d %s", code, body)
	}
	if code, body := exchange(handler, other, "railway", "staging"); code != 403 || !strings.Contains(body, "already used") {
		t.Fatalf("inactive grant: %d %s", code, body)
	}
	if code, body := exchange(handler, issued, "railway", "staging"); code != 200 {
		t.Fatalf("issued grant: %d %s", code, body)
	}
	// A made-up grant never reaches the control plane.
	if len(asked) != 2 {
		t.Fatalf("introspection requests: %v", asked)
	}
	for _, form := range asked {
		if form.Get("bap_use") != "true" || form.Get("bap_action") != credentialExchangeAction || form.Get("bap_resource") != exchangeResource ||
			form.Get("bap_request_digest") == "" || form.Get("bap_dpop") == "" || form.Get("bap_htm") != "POST" {
			t.Errorf("introspection request: %v", form)
		}
	}
}
