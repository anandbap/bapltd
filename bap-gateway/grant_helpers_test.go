package main

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"bap-gateway/internal/jose"
)

// The test issuer stands in for the control plane's public endpoints: RFC 8414
// metadata, the JWKS and a Token Status List. Its keys are derived from a
// "secret" name so tests read as before: a token "signed with another secret"
// is signed by a key the issuer does not publish.

var (
	testIssuerURL string
	statusMuTest  sync.Mutex
	revokedIdx    = map[int]bool{}
	nextIdx       = 1
)

// publishedSecrets name the keys the test issuer publishes.
var publishedSecrets = []string{tenantSecret, "test"}

func issuerKey(secret string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("gateway-test-issuer:" + secret))
	return ed25519.NewKeyFromSeed(seed[:])
}

// The agent's enrolled key, which grants are bound to (cnf.jkt).
var gatewayTestPrivate = ed25519.NewKeyFromSeed(make([]byte, 32)) // synthetic test key only

func gatewayTestJKT() string {
	jwk, _ := jose.PublicJWK(gatewayTestPrivate.Public())
	return jwk.Kid
}

func statusListToken() string {
	statusMuTest.Lock()
	size := nextIdx
	for i := range revokedIdx {
		size = max(size, i+1)
	}
	bits := make([]byte, size/8+1)
	for i := range revokedIdx {
		bits[i/8] |= 1 << (i % 8)
	}
	statusMuTest.Unlock()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(bits)
	_ = zw.Close()
	key := issuerKey(tenantSecret)
	jwk, _ := jose.PublicJWK(key.Public())
	tok, _ := jose.SignJSON(key, map[string]any{"typ": jose.TypStatusList, "kid": jwk.Kid}, map[string]any{
		"sub": testIssuerURL + "/oauth2/status/test", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "ttl": 1,
		"status_list": map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(buf.Bytes())},
	})
	return tok
}

// issuerHandler serves the issuer endpoints; other paths go to next.
func issuerHandler(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			var set jose.JWKS
			for _, s := range publishedSecrets {
				jwk, _ := jose.PublicJWK(issuerKey(s).Public())
				set.Keys = append(set.Keys, jwk)
			}
			writeJSON(w, http.StatusOK, set)
		case "/.well-known/oauth-authorization-server":
			writeJSON(w, http.StatusOK, map[string]any{"issuer": testIssuerURL})
		case "/oauth2/status/test":
			w.Header().Set("Content-Type", "application/statuslist+jwt")
			_, _ = w.Write([]byte(statusListToken()))
		default:
			if next == nil {
				http.NotFound(w, r)
				return
			}
			next(w, r)
		}
	}
}

func TestMain(m *testing.M) {
	srv := httptest.NewServer(issuerHandler(nil))
	testIssuerURL = srv.URL
	code := m.Run()
	srv.Close()
	os.Exit(code)
}

// withIssuer points a configuration at the test issuer.
func withIssuer(cfg GatewayConfig) GatewayConfig {
	cfg.Issuer = testIssuerURL
	cfg.IssuerJWKS = testIssuerURL + "/.well-known/jwks.json"
	return cfg
}

// fakeControlPlane serves the issuer endpoints and RFC 7662 introspection,
// answered by introspect.
func fakeControlPlane(t *testing.T, introspect func(form url.Values) map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(issuerHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/introspect" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		writeJSON(w, http.StatusOK, introspect(r.PostForm))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// activeFor is an introspection response for a used grant.
func activeFor(grantID, agent, app string) map[string]any {
	return map[string]any{"active": true, "jti": grantID, "sub": agent, "urn:bap:claims": map[string]any{"app_id": app}, "bap_used": true}
}

// makeTestToken issues a grant as the control plane does: an RFC 9068 access
// token signed with the key named by secret, bound to gatewayTestPrivate.
func makeTestToken(claims TokenClaims, secret string) string {
	w := jose.GrantToken{
		Iss: claims.Iss, Aud: claims.Aud, Iat: time.Now().Unix(), Exp: claims.Exp, Jti: claims.GrantID,
		ClientID: claims.Sub, Sub: claims.Sub, Scope: strings.Join(claims.Scopes, " "), Sid: claims.SessionID,
		Cnf: &jose.Confirmation{JKT: claims.CnfJKT},
		BAP: &jose.BAPContext{TokenUse: claims.TokenUse, AppID: claims.AppID, InstanceID: claims.InstanceID,
			Instance: claims.Instance, Assurance: claims.Assurance, IdentityTier: claims.IdentityTier},
	}
	// Every grant belongs to an agent instance; a test that wants to see a grant without one sets
	// Instance to "none".
	switch w.BAP.Instance {
	case "":
		w.BAP.Instance = "spiffe://bap.test/role/test/session/0"
	case "none":
		w.BAP.Instance = ""
	}
	if w.Iss == "" {
		w.Iss = testIssuerURL
	}
	if w.Aud == "" {
		w.Aud = defaultAudience
	}
	switch w.Cnf.JKT {
	case "":
		w.Cnf.JKT = gatewayTestJKT()
	case "none": // an unbound (bearer) grant
		w.Cnf = nil
	}
	if claims.Exp == 0 {
		w.Exp = time.Now().Add(time.Minute).Unix()
	}
	d := jose.OperationDetail{Type: jose.OperationDetailType, Identifier: claims.Resource, ResourceLimits: claims.ResourceLimits}
	if claims.Action != "" {
		d.Actions = []string{claims.Action}
	}
	if len(claims.Constraints) > 0 {
		var l jose.Limits
		_ = json.Unmarshal(claims.Constraints, &l)
		d.Limits = &l
	}
	w.AuthorizationDetails = []jose.OperationDetail{d}
	statusMuTest.Lock()
	idx := claims.StatusIdx
	if idx == 0 {
		idx = nextIdx
		nextIdx++
	}
	statusMuTest.Unlock()
	w.Status = &jose.StatusRef{StatusList: jose.StatusListRef{Idx: idx, URI: testIssuerURL + "/oauth2/status/test"}}
	key := issuerKey(secret)
	jwk, _ := jose.PublicJWK(key.Public())
	tok, _ := jose.SignJSON(key, map[string]any{"typ": jose.TypAccessToken, "kid": jwk.Kid}, w)
	return tok
}

// authorize presents token on r as an agent does: Authorization: DPoP, a
// DPoP proof, and, when the request has a body or a destination header, a
// Content-Digest and an HTTP Message Signature. Call it after every other
// header is set.
func authorize(r *http.Request, token string) {
	authorizeWith(r, token, gatewayTestPrivate)
}

func authorizeWith(r *http.Request, token string, key ed25519.PrivateKey) {
	r.Header.Set("Authorization", "DPoP "+token)
	uri := "http://" + r.Host + r.URL.RequestURI()
	proof, _ := jose.NewDPoP(key, r.Method, uri, token, time.Now())
	r.Header.Set("DPoP", proof)
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	components := []string{"@method", "@target-uri", "authorization"}
	if len(body) > 0 {
		r.Header.Set("Content-Digest", jose.ContentDigest(body))
		components = append(components, "content-digest")
	}
	if r.Header.Get("X-BAP-Target-URL") != "" {
		components = append(components, "x-bap-target-url")
	}
	if len(components) > 3 || r.URL.RawQuery != "" {
		input, sig, _ := jose.SignRequest(key, gatewayTestJKT(), r.Method, uri, r.Header, components, time.Now())
		r.Header.Set("Signature-Input", input)
		r.Header.Set("Signature", sig)
	}
}

// revokeIdx marks a status list entry revoked.
func revokeIdx(i int) {
	statusMuTest.Lock()
	revokedIdx[i] = true
	statusMuTest.Unlock()
	statusMu.Lock()
	statusCache = map[string]statusList{}
	statusMu.Unlock()
}
