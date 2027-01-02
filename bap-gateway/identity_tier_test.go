package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCheckIdentityTier(t *testing.T) {
	for _, c := range []struct {
		required, have string
		ok             bool
	}{
		{"", "", true}, {"any", "local", true}, {"enterprise", "enterprise", true},
		{"enterprise", "local", false}, {"enterprise", "", false}, {"enterprize", "enterprise", false},
	} {
		if err := checkIdentityTier(c.required, c.have); (err == nil) != c.ok {
			t.Errorf("%q %q: %v", c.required, c.have, err)
		}
	}
}

// A local identity is turned away whether it comes with a grant or with an identity token.
func TestAnEnterpriseGatewayRefusesALocalIdentity(t *testing.T) {
	var calls []url.Values
	cp := decisionServer(t, http.StatusOK, activeDecision(gatewayTestJKT()), &calls)
	cfg := withIssuer(GatewayConfig{ControlPlane: cp.URL, UseConsume: true, RequireIdentity: "enterprise"})
	for name, token := range map[string]string{
		"grant":          makeTestToken(TokenClaims{Sub: "a", GrantID: "g-tier", IdentityTier: "local"}, tenantSecret),
		"identity token": makeIdentityToken(defaultAudience, time.Now().Add(time.Minute)),
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
		authorize(r, token)
		ok, _, err := validateGrantWithDetails(cfg, r, token, "HTTP:GET", "/api/x", "", "")
		if ok || err == nil || !strings.Contains(err.Error(), "only enterprise identities") {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("the control plane was asked %d times", len(calls))
	}
}
