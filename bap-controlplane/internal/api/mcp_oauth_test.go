package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/otc"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/registry"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

// fakeIdP signs one person in, whatever code it is given, and echoes the nonce it was last asked for.
func fakeIdP(t *testing.T, nonce *string, groups []string) *httptest.Server {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/auth", "token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/keys"})
		case "/keys":
			writeJSON(w, 200, map[string]any{"keys": []map[string]any{{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub)}}})
		case "/token":
			part := func(v any) string {
				raw, _ := json.Marshal(v)
				return base64.RawURLEncoding.EncodeToString(raw)
			}
			body := part(map[string]any{"alg": "EdDSA", "kid": "k1"}) + "." + part(map[string]any{"iss": idp.URL, "aud": "bap", "sub": "user-1",
				"email": "dev@example.test", "email_verified": true, "groups": groups, "nonce": *nonce,
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
			writeJSON(w, 200, map[string]any{"id_token": body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(body)))})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	return idp
}

const mcpTestResource = "http://localhost:8090/mcp"

// auditedFixture is durableFixture with an audit trail, to see what survives a restart.
func auditedFixture(t *testing.T, dir string) *Server {
	t.Helper()
	sessions, err := session.NewStoreWithDB(filepath.Join(dir, "authority.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	pol := policy.NewStore("permit(principal, action, resource);", "{}")
	signer, err := policy.LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	pol.SetSigner(signer)
	s := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("stable-test-secret-long-enough-for-pilot", time.Minute), pol, audit.NewStore(), sessions)
	s.SetAdminSecurity("admin-secret-test", false)
	if err := s.EnableDurability(true); err != nil {
		t.Fatal(err)
	}
	return s
}

func mcpFixture(t *testing.T, dir, idp string) *Server {
	t.Helper()
	s := auditedFixture(t, dir)
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: idp, ClientID: "bap", ClaimGroups: "groups"})
	path := filepath.Join(dir, "mcp.json")
	cfg := `{"resources":[{"resource":"` + mcpTestResource + `","name":"Demo","allow":[{"groups":["developers"],"tools":["read_file"]}]}],
		"clients":[{"client_id":"demo","client_name":"Demo client","redirect_uris":["http://127.0.0.1/callback"]}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadMCPConfig(path); err != nil {
		t.Fatal(err)
	}
	return s
}

func serve(s *Server, method, target string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "127.0.0.1:40000"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if strings.HasPrefix(target, "/oauth2/introspect") {
		r.Header.Set("Authorization", "Bearer admin-secret-test")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// The whole flow, then a restart. Sign-in steps are taken on two servers, since they store nothing.
func TestAnMCPClientSignsInAndIsHeldToItsTools(t *testing.T) {
	var nonce string
	idp := fakeIdP(t, &nonce, []string{"developers", "unrelated"})
	dir := t.TempDir()
	b := mcpFixture(t, dir, idp.URL) // opened first: only the last one opened may write
	a := mcpFixture(t, dir, idp.URL)

	verifier := "a-verifier-that-is-long-enough-for-pkce-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	ask := url.Values{"response_type": {"code"}, "client_id": {"demo"}, "redirect_uri": {"http://127.0.0.1:5555/callback"}, "state": {"client-state"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "resource": {mcpTestResource}}

	consent := serve(a, "GET", "/oauth2/authorize?"+ask.Encode(), nil, nil)
	if consent.Code != 200 {
		t.Fatalf("consent page: %d %s", consent.Code, consent.Body.String())
	}
	found := regexp.MustCompile(`name="request" value="([^"]+)"`).FindStringSubmatch(consent.Body.String())
	if found == nil {
		t.Fatal("no request in the consent page")
	}
	press := url.Values{"request": {found[1]}}
	if w := serve(b, "POST", "/oauth2/authorize", press, nil); w.Code != 403 {
		t.Fatalf("the button pressed from another browser: %d", w.Code)
	}
	away := serve(b, "POST", "/oauth2/authorize", press, consent.Result().Cookies()[0])
	if away.Code != 302 {
		t.Fatalf("to the identity provider: %d %s", away.Code, away.Body.String())
	}
	upstream, _ := url.Parse(away.Header().Get("Location"))
	nonce = upstream.Query().Get("nonce")

	back := serve(a, "GET", "/oauth2/callback?code=x&state="+url.QueryEscape(upstream.Query().Get("state")), nil, away.Result().Cookies()[0])
	if back.Code != 302 {
		t.Fatalf("callback: %d %s", back.Code, back.Body.String())
	}
	client, _ := url.Parse(back.Header().Get("Location"))
	code := client.Query().Get("code")
	if code == "" || client.Host != "127.0.0.1:5555" || client.Query().Get("state") != "client-state" || client.Query().Get("iss") != a.minter.Issuer() {
		t.Fatalf("redirect to the client: %s", client)
	}

	redeem := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"demo"},
		"redirect_uri": {"http://127.0.0.1:5555/callback"}, "code_verifier": {"wrong"}, "resource": {mcpTestResource}}
	if w := serve(a, "POST", "/oauth2/token", redeem, nil); w.Code != 400 {
		t.Fatalf("wrong PKCE verifier: %d", w.Code)
	}
	redeem.Set("code_verifier", verifier)
	got := serve(a, "POST", "/oauth2/token", redeem, nil)
	var tok struct {
		Token string `json:"access_token"`
	}
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &tok) != nil {
		t.Fatalf("token: %d %s", got.Code, got.Body.String())
	}
	if w := serve(a, "POST", "/oauth2/token", redeem, nil); w.Code != 400 {
		t.Fatalf("the code used a second time: %d", w.Code)
	}

	introspect := func(token, tool string) map[string]any {
		w := serve(a, "POST", "/oauth2/introspect", url.Values{"token": {token}, "bap_action": {tool}}, nil)
		var out map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("introspect: %d %s", w.Code, w.Body.String())
		}
		return out
	}
	if out := introspect(tok.Token, "read_file"); out["active"] != true || out["bap_allowed"] != true || out["aud"] != mcpTestResource || out["username"] != "dev@example.test" {
		t.Fatalf("allowed tool: %v", out)
	}
	if out := introspect(tok.Token, "delete_file"); out["bap_allowed"] != false {
		t.Fatalf("a tool no rule allows: %v", out)
	}
	if out := introspect(tok.Token+"x", "read_file"); out["active"] != false {
		t.Fatalf("an altered token: %v", out)
	}
	if out := introspect(mcpTokenPrefix+code, "read_file"); out["active"] != false {
		t.Fatalf("a code presented as a token: %v", out)
	}
	// Not a grant: the grant endpoints do not know it.
	if _, err := a.minter.Verify(tok.Token); err == nil {
		t.Fatal("the MCP token verifies as a grant")
	}

	// After a restart the code is still spent, and what happened is still on record.
	c := mcpFixture(t, dir, idp.URL)
	if w := serve(c, "POST", "/oauth2/token", redeem, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "already") {
		t.Fatalf("the code after a restart: %d %s", w.Code, w.Body.String())
	}
	recorded := map[string]bool{}
	for _, e := range c.auditStore.List(1000) {
		recorded[e.Executable+" "+e.Decision] = true
	}
	for _, want := range []string{"mcp.sign_in allowed", "mcp:read_file allowed", "mcp:delete_file denied"} {
		if !recorded[want] {
			t.Errorf("not on record after a restart: %s (have %v)", want, recorded)
		}
	}
}

func TestMCPSignInIsOffByDefault(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	if w := serve(s, "GET", "/oauth2/authorize", nil, nil); w.Code != 404 {
		t.Fatalf("authorize without configuration: %d", w.Code)
	}
}

func TestMCPRedirectURIs(t *testing.T) {
	registered := []string{"https://app.example.test/cb", "http://localhost/cb"}
	for uri, want := range map[string]bool{
		"https://app.example.test/cb": true, "http://localhost:9999/cb": true,
		"https://app.example.test:444/cb": false, "http://localhost:9999/other": false,
		"http://127.0.0.1:1/cb": false, "http://app.example.test/cb": false, "https://evil.example.test/cb": false,
	} {
		if got := redirectMatches(registered, uri); got != want {
			t.Errorf("%s: %v, want %v", uri, got, want)
		}
	}
	for _, address := range []string{"127.0.0.1:443", "10.0.0.5:443", "169.254.169.254:443", "[::1]:443", "[fd00::1]:443", "100.64.0.1:443"} {
		if publicOnly("tcp", address, nil) == nil {
			t.Errorf("client metadata fetched from %s", address)
		}
	}
}
