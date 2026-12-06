package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// present validates token on a fresh request, presented as the agent does.
func present(cfg GatewayConfig, token, action, resource string) (bool, *TokenClaims, error) {
	r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	authorize(r, token)
	return validateGrantWithDetails(cfg, r, token, action, resource, "", "")
}

func TestOfflineGrantIsAcceptedOnce(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	claims := TokenClaims{GrantID: "grant-once", Sub: "agent", AppID: "app", Scopes: []string{"*"}, Exp: time.Now().Add(time.Minute).Unix()}
	token := makeTestToken(claims, tenantSecret)
	if valid, _, err := present(cfg, token, "HTTP:GET", "/api/x"); !valid {
		t.Fatalf("first use: %v", err)
	}
	if valid, _, _ := present(cfg, token, "HTTP:GET", "/api/x"); valid {
		t.Fatal("second use was accepted")
	}
	claims.GrantID = ""
	if valid, _, _ := present(cfg, makeTestToken(claims, tenantSecret), "HTTP:GET", "/api/x"); valid {
		t.Fatal("a grant without an ID was accepted")
	}
}

func TestOfflineVerificationEnforcesScopes(t *testing.T) {
	const push = "github://corp-org/repos/corp-org/repo/pulls"
	for _, tc := range []struct {
		name             string
		scopes           []string
		bound            [2]string // the grant's own action and resource
		action, resource string
		allowed          bool
	}{
		{name: "no scope and nothing named", action: "HTTP:POST", resource: push},
		{name: "default scopes", scopes: []string{"cli:exec", "zero-trust"}, action: "financial.records.read", resource: "/api/v1/financial-records"},
		{name: "everything", scopes: []string{"*"}, action: "HTTP:POST", resource: push, allowed: true},
		{name: "prefixes", scopes: []string{"HTTP:*", "github://corp-org/*"}, action: "HTTP:POST", resource: push, allowed: true},
		{name: "another organization", scopes: []string{"HTTP:*", "github://corp-internal/*"}, action: "HTTP:POST", resource: push},
		{name: "another method", scopes: []string{"HTTP:GET", "github://corp-org/*"}, action: "HTTP:POST", resource: push},
		{name: "resource without action", scopes: []string{"github://corp-org/*"}, action: "HTTP:POST", resource: push},
		{name: "action without resource", scopes: []string{"HTTP:*"}, action: "HTTP:POST", resource: push},
		{name: "read scope reads", scopes: []string{"api:read"}, action: "financial.records.read", resource: "/api/v1/financial-records", allowed: true},
		{name: "read scope writes", scopes: []string{"api:read"}, action: "financial.records.write", resource: "/api/v1/financial-records"},
		{name: "write scope transfers", scopes: []string{"api:write"}, action: "core_banking.transfer", resource: "/api/v1/core-banking/transfer", allowed: true},
		{name: "API scope elsewhere", scopes: []string{"api:write"}, action: "core_banking.transfer", resource: push},
		{name: "named action and resource", scopes: []string{"zero-trust"}, bound: [2]string{"HTTP:POST", push}, action: "HTTP:POST", resource: push, allowed: true},
		// As at consumption.
		{name: "named resource and no scope", bound: [2]string{"", push}, action: "HTTP:POST", resource: push, allowed: true},
		{name: "named action, scope for the resource", scopes: []string{"github://corp-org/*"}, bound: [2]string{"HTTP:POST", ""}, action: "HTTP:POST", resource: push, allowed: true},
		{name: "named action and no scope", bound: [2]string{"HTTP:POST", ""}, action: "HTTP:POST", resource: push},
	} {
		token := makeTestToken(TokenClaims{GrantID: "grant-scope " + tc.name, Sub: "agent", AppID: "app", Scopes: tc.scopes,
			Action: tc.bound[0], Resource: tc.bound[1], Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret)
		valid, _, err := present(withIssuer(GatewayConfig{SecretKey: tenantSecret}), token, tc.action, tc.resource)
		if valid != tc.allowed || (err == nil) != tc.allowed {
			t.Errorf("%s: valid %v, %v", tc.name, valid, err)
		}
	}
}
