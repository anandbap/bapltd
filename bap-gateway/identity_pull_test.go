package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-gateway/internal/jose"
)

const testInstance = "spiffe://bap.test/role/test/session/0"

// makeIdentityToken signs an identity token as the control plane does.
func makeIdentityToken(audience string, expires time.Time) string {
	key := issuerKey(tenantSecret)
	jwk, _ := jose.PublicJWK(key.Public())
	tok, _ := jose.SignJSON(key, map[string]any{"typ": jose.TypIdentity, "kid": jwk.Kid}, jose.GrantToken{
		Iss: testIssuerURL, Sub: testInstance, Aud: audience, Iat: time.Now().Unix(), Exp: expires.Unix(), Jti: "id-1",
		Cnf: &jose.Confirmation{JKT: gatewayTestJKT()},
		BAP: &jose.BAPContext{TokenUse: "identity", Instance: testInstance, Assurance: "process", IdentityTier: "local"},
	})
	return tok
}

// decisionServer is a control plane that answers pulled decisions with status and body.
func decisionServer(t *testing.T, status int, body map[string]any, calls *[]url.Values) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(issuerHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/gateway/decide" {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		*calls = append(*calls, r.PostForm)
		writeJSON(w, status, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func activeDecision(jkt string) map[string]any {
	return map[string]any{"active": true, "jti": "g-1", "sub": testInstance, "cnf": map[string]any{"jkt": jkt},
		"urn:bap:claims": map[string]any{"app_id": "a", "instance": testInstance}}
}

func pull(cfg GatewayConfig, token string) (bool, error) {
	r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	authorize(r, token)
	ok, _, err := validateGrantWithDetails(cfg, r, token, "HTTP:GET", "/api/x", "", "")
	return ok, err
}

func TestAnIdentityTokenIsDecidedByTheControlPlane(t *testing.T) {
	var calls []url.Values
	cp := decisionServer(t, http.StatusOK, activeDecision(gatewayTestJKT()), &calls)
	token := makeIdentityToken(defaultAudience, time.Now().Add(time.Minute))
	ok, err := pull(withIssuer(GatewayConfig{ControlPlane: cp.URL, UseConsume: true}), token)
	if !ok || err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].Get("token") != token || calls[0].Get("action") != "HTTP:GET" || calls[0].Get("resource") != "/api/x" || calls[0].Get("dpop") == "" {
		t.Fatalf("%v", calls)
	}
}

func TestNoDecisionMeansNoRequest(t *testing.T) {
	token := makeIdentityToken(defaultAudience, time.Now().Add(time.Minute))
	for name, answer := range map[string]struct {
		status int
		body   map[string]any
	}{
		"inactive":          {http.StatusOK, map[string]any{"active": false, "bap_reason": "no rule"}},
		"broken":            {http.StatusInternalServerError, map[string]any{}},
		"for another key":   {http.StatusOK, activeDecision("someone-else")},
		"needs a person":    {http.StatusForbidden, map[string]any{"error": "write_approval_required"}},
	} {
		var calls []url.Values
		cp := decisionServer(t, answer.status, answer.body, &calls)
		if ok, err := pull(withIssuer(GatewayConfig{ControlPlane: cp.URL, UseConsume: true}), token); ok || err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if ok, err := pull(withIssuer(GatewayConfig{ControlPlane: gone.URL, UseConsume: true}), token); ok || err == nil {
		t.Error("an unreachable control plane allowed the request")
	}
}

func TestABadIdentityTokenIsRefusedBeforeAnyCall(t *testing.T) {
	var calls []url.Values
	cp := decisionServer(t, http.StatusOK, activeDecision(gatewayTestJKT()), &calls)
	central := withIssuer(GatewayConfig{ControlPlane: cp.URL, UseConsume: true})
	good := makeIdentityToken(defaultAudience, time.Now().Add(time.Minute))
	offline, grantOnly := central, central
	offline.UseConsume = false
	grantOnly.GrantOnly = true
	for name, c := range map[string]struct {
		cfg   GatewayConfig
		token string
	}{
		"another audience":    {central, makeIdentityToken("urn:bap:gateway:other", time.Now().Add(time.Minute))},
		"expired":             {central, makeIdentityToken(defaultAudience, time.Now().Add(-time.Minute))},
		"offline":             {offline, good},
		"a grant-only route":  {grantOnly, good},
		"changed signature":   {central, good[:strings.LastIndex(good, ".")+1] + "AAAA"},
	} {
		if ok, err := pull(c.cfg, c.token); ok || err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	// The body changed after it was signed.
	r := httptest.NewRequest(http.MethodPost, "/api/x", strings.NewReader("one"))
	authorize(r, good)
	changed := httptest.NewRequest(http.MethodPost, "/api/x", strings.NewReader("two"))
	changed.Header = r.Header
	if ok, _, err := validateGrantWithDetails(central, changed, good, "HTTP:POST", "/api/x", "", ""); ok || err == nil {
		t.Error("a changed body was allowed")
	}
	if len(calls) != 0 {
		t.Fatalf("the control plane was asked %d times", len(calls))
	}
}
