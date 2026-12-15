package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeGitHub struct {
	calls []*http.Request
	body  string
}

func TestGitHubEgressAddsTheCredentialOnlyToAGrantedRequest(t *testing.T) {
	const ghToken = "ghp_only_the_gateway_has_this"
	var gh fakeGitHub
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gh.body = string(raw)
		gh.calls = append(gh.calls, r.Clone(r.Context()))
		if strings.HasSuffix(r.URL.Path, "/echo") {
			_, _ = io.WriteString(w, r.Header.Get("Authorization"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=private")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"number":7}`)
	}))
	defer upstream.Close()

	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	handler := pepEgressGuard(cfg, egressHandler(ghToken, upstream.URL, upstream.Client()))
	n := 0
	send := func(grantAction, grantResource, target string) *httptest.ResponseRecorder {
		t.Helper()
		n++
		token := makeTestToken(TokenClaims{GrantID: "grant-gh-" + time.Now().Format(time.RFC3339Nano) + strings.Repeat("x", n), Sub: "agent", AppID: "app",
			Action: grantAction, Resource: grantResource, Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/proxy", strings.NewReader(`{"title":"from an agent"}`))
		r.Header.Set("X-BAP-Target-URL", target)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", "agent=cookie")
		authorize(r, token)
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}

	w := send("HTTP:POST", boundResource, boundTarget)
	if w.Code != http.StatusCreated || w.Body.String() != `{"number":7}` {
		t.Fatalf("granted request: %d %s", w.Code, w.Body.String())
	}
	if len(gh.calls) != 1 {
		t.Fatalf("GitHub was called %d times", len(gh.calls))
	}
	got := gh.calls[0]
	if got.Method != http.MethodPost || got.URL.Path != "/repos/corp-org/repo/pulls" || gh.body != `{"title":"from an agent"}` {
		t.Fatalf("GitHub received %s %s %q", got.Method, got.URL.Path, gh.body)
	}
	if got.Header.Get("Authorization") != "Bearer "+ghToken {
		t.Fatal("GitHub did not receive the gateway's credential")
	}
	for _, h := range []string{"DPoP", "Cookie", "Signature", "X-Bap-Target-Url", "X-Bap-Verified-Workload"} {
		if got.Header.Get(h) != "" {
			t.Errorf("%s was passed on to GitHub", h)
		}
	}
	if w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), ghToken) {
		t.Fatal("the agent received something it should not")
	}

	for name, tc := range map[string]struct{ action, resource, target string }{
		"grant for another repository": {"HTTP:POST", "github://corp-org/repos/corp-org/other/pulls", boundTarget},
		"grant for another method":     {"HTTP:GET", boundResource, boundTarget},
		"another organization":         {"HTTP:POST", "github://someone-else/repos/someone-else/repo/pulls", "https://api.github.com/repos/someone-else/repo/pulls"},
		"plain http":                   {"HTTP:POST", boundResource, "http://api.github.com/repos/corp-org/repo/pulls"},
		"another github host":          {"HTTP:POST", boundResource, "https://uploads.github.com/repos/corp-org/repo/pulls"},
		"another port":                 {"HTTP:POST", boundResource, "https://api.github.com:8443/repos/corp-org/repo/pulls"},
		"escaped path":                 {"HTTP:POST", boundResource, "https://api.github.com/repos/corp-org/repo/pull%73"},
		"encoded slash":                {"HTTP:POST", "github://corp-org/repos/corp-org/repo/pulls/1/merge", "https://api.github.com/repos/corp-org/repo/pulls%2F1%2Fmerge"},
		"fork":                         {"HTTP:POST", "github://corp-org/repos/corp-org/repo/forks", "https://api.github.com/repos/corp-org/repo/forks"},
		"transfer":                     {"HTTP:POST", "github://corp-org/repos/corp-org/repo/transfer", "https://api.github.com/repos/corp-org/repo/transfer"},
		"generate from template":       {"HTTP:POST", "github://corp-org/repos/corp-org/repo/generate", "https://api.github.com/repos/corp-org/repo/generate"},
	} {
		before := len(gh.calls)
		if w := send(tc.action, tc.resource, tc.target); w.Code < 400 {
			t.Errorf("%s: answered %d", name, w.Code)
		}
		if len(gh.calls) != before {
			t.Errorf("%s: reached GitHub", name)
		}
	}

	echo := "https://api.github.com/repos/corp-org/repo/echo"
	if w := send("HTTP:POST", "github://corp-org/repos/corp-org/repo/echo", echo); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), ghToken) {
		t.Fatalf("a response containing the credential reached the agent: %d %s", w.Code, w.Body.String())
	}
}

func TestGitHubEgressIsOffWithoutAToken(t *testing.T) {
	cfg := withIssuer(GatewayConfig{SecretKey: tenantSecret})
	token := makeTestToken(TokenClaims{GrantID: "grant-gh-off", Sub: "agent", AppID: "app", Action: "HTTP:POST", Resource: boundResource}, tenantSecret)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/proxy", nil)
	r.Header.Set("X-BAP-Target-URL", boundTarget)
	authorize(r, token)
	w := httptest.NewRecorder()
	pepEgressGuard(cfg, egressHandler("", "", nil))(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"permitted"`) {
		t.Fatalf("without a token the endpoint must behave as before: %d %s", w.Code, w.Body.String())
	}
}
