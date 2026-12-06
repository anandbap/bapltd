package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-gateway/internal/jose"
)

// The gateway accepts only a standard grant (ADR-012): an RFC 9068 access
// token from the trusted issuer, for this audience, presented with a DPoP
// proof by the key it is bound to, and not revoked in the status list.
func TestGatewayRefusesGrantsThatAreNotStandardAndBound(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	grant := func(id string, change func(*TokenClaims)) string {
		c := TokenClaims{GrantID: id, Sub: "agent", AppID: "app", Scopes: []string{"*"}}
		if change != nil {
			change(&c)
		}
		return makeTestToken(c, tenantSecret)
	}
	use := func(token string, prepare func(*http.Request)) error {
		r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
		authorize(r, token)
		if prepare != nil {
			prepare(r)
		}
		_, _, err := validateGrantWithDetails(cfg, r, token, "HTTP:GET", "/api/x", "", "")
		return err
	}
	if err := use(grant("std-ok", nil), nil); err != nil {
		t.Fatalf("standard grant refused: %v", err)
	}

	for name, tc := range map[string]struct {
		token   string
		prepare func(*http.Request)
		want    string
	}{
		"another audience": {token: grant("std-aud", func(c *TokenClaims) { c.Aud = "urn:bap:another-gateway" }), want: "audience"},
		"another issuer":   {token: grant("std-iss", func(c *TokenClaims) { c.Iss = "https://evil.test" }), want: "issuer"},
		"unpublished key":  {token: makeTestToken(TokenClaims{GrantID: "std-key", Sub: "agent", Scopes: []string{"*"}}, "unpublished"), want: "signature"},
		"no DPoP proof": {token: grant("std-nodpop", nil), prepare: func(r *http.Request) {
			r.Header.Del("DPoP")
		}, want: "DPoP"},
		"proof by another key": {token: grant("std-wrongkey", nil), prepare: func(r *http.Request) {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
			other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
			proof, _ := jose.NewDPoP(other, r.Method, "http://"+r.Host+r.URL.RequestURI(), token, time.Now())
			r.Header.Set("DPoP", proof)
		}, want: "jkt"},
		"proof for another URL": {token: grant("std-htu", nil), prepare: func(r *http.Request) {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
			proof, _ := jose.NewDPoP(gatewayTestPrivate, r.Method, "http://"+r.Host+"/api/other", token, time.Now())
			r.Header.Set("DPoP", proof)
		}, want: "proof is for"},
		// A grant with no cnf is a bearer token; the gateway refuses it.
		"unbound grant": {token: grant("std-nocnf", func(c *TokenClaims) { c.CnfJKT = "none" }), want: "not bound"},
		// Bound to the shared workstation key, not to an agent instance.
		"no instance": {token: grant("std-noinst", func(c *TokenClaims) { c.Instance = "none" }), want: "agent instance"},
		"expired":       {token: grant("std-exp", func(c *TokenClaims) { c.Exp = time.Now().Add(-time.Minute).Unix() }), want: "expired"},
	} {
		err := use(tc.token, tc.prepare)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.want)
		}
	}
}

func TestGatewayRefusesAReplayedDPoPProof(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	token := makeTestToken(TokenClaims{GrantID: "std-replay", Sub: "agent", Scopes: []string{"*"}}, tenantSecret)
	first := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	authorize(first, token)
	if _, err := verifyGrantRequest(cfg, first, token); err != nil {
		t.Fatal(err)
	}
	again := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	again.Header = first.Header.Clone()
	if _, err := verifyGrantRequest(cfg, again, token); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replayed proof: %v", err)
	}
}

func TestGatewayRefusesARevokedGrant(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	const idx = 9000
	token := makeTestToken(TokenClaims{GrantID: "std-revoked", Sub: "agent", Scopes: []string{"*"}, StatusIdx: idx}, tenantSecret)
	revokeIdx(idx)
	if _, _, err := present(cfg, token, "HTTP:GET", "/api/x"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked grant: %v", err)
	}
}

// A body or destination the gateway acts on must be covered by the
// presenter's HTTP Message Signature; DPoP alone does not cover them.
func TestGatewayRequiresAMessageSignatureOverTheBody(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	send := func(id string, tamper func(*http.Request)) error {
		token := makeTestToken(TokenClaims{GrantID: id, Sub: "agent", Scopes: []string{"*"}}, tenantSecret)
		r := httptest.NewRequest(http.MethodPost, "/api/x", strings.NewReader(`{"amount":10}`))
		authorize(r, token)
		tamper(r)
		_, err := verifyGrantRequest(cfg, r, token)
		return err
	}
	if err := send("std-sig-ok", func(*http.Request) {}); err != nil {
		t.Fatalf("signed request refused: %v", err)
	}
	for name, tamper := range map[string]func(*http.Request){
		"no signature": func(r *http.Request) { r.Header.Del("Signature"); r.Header.Del("Signature-Input") },
		"changed body": func(r *http.Request) { r.Body = jsonBody(`{"amount":99}`) },
		"changed digest": func(r *http.Request) {
			r.Body = jsonBody(`{"amount":99}`)
			r.Header.Set("Content-Digest", jose.ContentDigest([]byte(`{"amount":99}`)))
		},
	} {
		if err := send("std-sig-"+strings.ReplaceAll(name, " ", "-"), tamper); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func jsonBody(s string) *readCloser { return &readCloser{strings.NewReader(s)} }

type readCloser struct{ *strings.Reader }

func (*readCloser) Close() error { return nil }

func TestGatewayPublishesProtectedResourceMetadata(t *testing.T) {
	cfg := withIssuer(GatewayConfig{Audience: "https://gw.test"})
	w := httptest.NewRecorder()
	protectedResourceMetadata(cfg)(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	var meta map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	servers, _ := meta["authorization_servers"].([]any)
	if meta["resource"] != "https://gw.test" || len(servers) != 1 || servers[0] != testIssuerURL || meta["dpop_bound_access_tokens_required"] != true {
		t.Fatalf("metadata = %v", meta)
	}
	// The grant's audience must be this gateway's.
	token := makeTestToken(TokenClaims{GrantID: "std-meta", Sub: "agent", Scopes: []string{"*"}, Aud: "https://gw.test"}, tenantSecret)
	if _, _, err := present(cfg, token, "HTTP:GET", "/api/x"); err != nil {
		t.Fatalf("grant for the configured audience: %v", err)
	}
}

// The signature covers @target-uri with its query (RFC 9421), as clients sign it.
func TestGatewayVerifiesASignedRequestWithAQuery(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	token := makeTestToken(TokenClaims{GrantID: "std-query", Sub: "agent", Scopes: []string{"*"}}, tenantSecret)
	r := httptest.NewRequest(http.MethodPost, "/api/x?account=1&x=a%20b", strings.NewReader(`{"amount":10}`))
	authorize(r, token)
	if _, err := verifyGrantRequest(cfg, r, token); err != nil {
		t.Fatalf("signed request with a query: %v", err)
	}
	other := makeTestToken(TokenClaims{GrantID: "std-query-2", Sub: "agent", Scopes: []string{"*"}}, tenantSecret)
	moved := httptest.NewRequest(http.MethodPost, "/api/x?account=1", strings.NewReader(`{"amount":10}`))
	authorize(moved, other)
	moved.URL.RawQuery, moved.RequestURI = "account=2", "/api/x?account=2"
	if _, err := verifyGrantRequest(cfg, moved, other); err == nil {
		t.Fatal("signature for ?account=1 accepted on ?account=2")
	}
}
