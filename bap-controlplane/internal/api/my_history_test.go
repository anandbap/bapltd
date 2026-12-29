package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

func TestMyHistoryShowsOnlyMySessions(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	s.auditStore = audit.NewStore()
	var nonce string
	idp := fakeIdP(t, &nonce, nil)
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: idp.URL, ClientID: "bap"})
	for id, email := range map[string]string{"sess-mine": "dev@example.test", "sess-theirs": "other@example.test"} {
		if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: id, AppID: "claude-code", UserEmail: email}); err != nil {
			t.Fatal(err)
		}
		s.auditStore.Ingest([]audit.Event{{EventID: "p-" + id, SessionID: id, FullCommand: "USER_PROMPT_SUBMITTED",
			Executable: "user_prompt", UserPrompt: "MARK-" + id, PromptCaptured: true, Timestamp: time.Now().UTC().Format(time.RFC3339)}})
	}
	if w := serve(s, "GET", "/my?session_id=sess-mine", nil, nil); strings.Contains(w.Body.String(), "MARK-") {
		t.Fatalf("without signing in: %s", w.Body)
	}

	away := serve(s, "GET", "/my/signin?provider=company", nil, nil)
	if away.Code != 302 {
		t.Fatalf("signin: %d %s", away.Code, away.Body)
	}
	to, _ := url.Parse(away.Header().Get("Location"))
	nonce = to.Query().Get("nonce")
	back := "/admin/callback?code=x&state=" + url.QueryEscape(to.Query().Get("state"))
	if w := serve(s, "GET", back, nil, nil); w.Code != 403 {
		t.Fatalf("callback in another browser: %d", w.Code)
	}
	var cookie *http.Cookie
	for _, c := range serve(s, "GET", back, nil, away.Result().Cookies()[0]).Result().Cookies() {
		if c.Name == myCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	list := serve(s, "GET", "/my", nil, cookie).Body.String()
	if !strings.Contains(list, "sess-mine") || strings.Contains(list, "sess-theirs") {
		t.Fatalf("list: %s", list)
	}
	if w := serve(s, "GET", "/my?session_id=sess-mine", nil, cookie); !strings.Contains(w.Body.String(), "MARK-sess-mine") {
		t.Fatalf("own session: %d %s", w.Code, w.Body)
	}
	if w := serve(s, "GET", "/my?session_id=sess-theirs", nil, cookie); w.Code != 404 {
		t.Fatalf("another's session: %d %s", w.Code, w.Body)
	}
	// The cookie opens nothing else.
	if w := serve(s, "GET", "/api/v1/audit/events", nil, cookie); w.Code == 200 {
		t.Fatalf("it reads the audit log: %d", w.Code)
	}
}

func TestSocialSignInToMyHistory(t *testing.T) {
	t.Setenv("BAP_GOOGLE_CLIENT_ID", "g")
	t.Setenv("BAP_GOOGLE_CLIENT_SECRET", "gs")
	t.Setenv("BAP_GITHUB_CLIENT_ID", "h")
	t.Setenv("BAP_GITHUB_CLIENT_SECRET", "hs")
	s := durableFixture(t, t.TempDir())
	if got := s.signInProviders(); len(got) != 2 {
		t.Fatalf("providers: %v", got)
	}
	// start begins a sign-in and returns the state and this browser's cookie.
	start := func(provider string) (string, *http.Cookie) {
		away := serve(s, "GET", "/my/signin?provider="+provider, nil, nil)
		if away.Code != 302 {
			t.Fatalf("signin: %d %s", away.Code, away.Body)
		}
		to, _ := url.Parse(away.Header().Get("Location"))
		return to.Query().Get("state"), away.Result().Cookies()[0]
	}
	// finish is the callback after the provider has vouched for email.
	finish := func(handler http.HandlerFunc, state, email string, cookie *http.Cookie) int {
		r := httptest.NewRequest(http.MethodGet, "/cb?code=x&state="+url.QueryEscape(state), nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler(w, r.WithContext(context.WithValue(r.Context(), providerEmailKey{}, email)))
		return w.Code
	}
	for provider, handler := range map[string]http.HandlerFunc{"google": s.handleGoogleCallback, "github": s.handleGitHubCallback} {
		state, cookie := start(provider)
		if code := finish(handler, state, "dev@example.test", nil); code != 403 {
			t.Fatalf("%s in another browser: %d", provider, code)
		}
		if code := finish(handler, state, "dev@example.test", cookie); code != 302 {
			t.Fatalf("%s: %d", provider, code)
		}
	}
	state, cookie := start("google")
	s.sessionStore.RevokeUser("dev@example.test", "left")
	if code := finish(s.handleGoogleCallback, state, "dev@example.test", cookie); code != 403 {
		t.Fatalf("a revoked person: %d", code)
	}
	// With a company provider set up, a personal account no longer signs anyone in.
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	if code := finish(s.handleGoogleCallback, state, "other@example.test", cookie); code != 403 {
		t.Fatalf("google after the company provider was set up: %d", code)
	}
}

func TestOnlyVerifiedGitHubAddresses(t *testing.T) {
	emails := []githubAddress{{Email: "boss@corp.test"}, {Email: "me@home.test", Primary: true, Verified: true}, {Email: "me@corp.test", Verified: true}}
	for public, want := range map[string]string{"me@corp.test": "me@corp.test", "boss@corp.test": "me@home.test", "": "me@home.test"} {
		if got := pickVerified(public, emails); got != want {
			t.Errorf("public %q: %q, want %q", public, got, want)
		}
	}
}

func TestReadingMyHistoryIsRecordedAfterARestart(t *testing.T) {
	t.Setenv("BAP_GOOGLE_CLIENT_ID", "g")
	t.Setenv("BAP_GOOGLE_CLIENT_SECRET", "gs")
	dir := t.TempDir()
	s := auditedFixture(t, dir)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-a", AppID: "claude-code", UserEmail: "dev@example.test"}); err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: myCookie, Value: s.seal("my-history", mySession{Email: "dev@example.test", Exp: time.Now().Add(myTime).Unix()})}
	if w := serve(s, "GET", "/my?session_id=sess-a", nil, cookie); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, e := range auditedFixture(t, dir).auditStore.List(100) {
		if e.Executable == "history.self_view" {
			return
		}
	}
	t.Fatal("the read is not on record after a restart")
}

// With Google or GitHub there are no groups: administrators are named by address.
func TestAnAdministratorNamedByAddressSignsInWithGitHub(t *testing.T) {
	t.Setenv("BAP_ADMIN_EMAILS", "Boss@example.test")
	t.Setenv("BAP_GITHUB_CLIENT_ID", "h")
	t.Setenv("BAP_GITHUB_CLIENT_SECRET", "hs")
	s := durableFixture(t, t.TempDir())
	signIn := func(email string, sameBrowser bool) (int, *http.Cookie) {
		away := serve(s, "GET", "/admin/signin", nil, nil)
		if away.Code != 302 {
			t.Fatalf("signin: %d %s", away.Code, away.Body)
		}
		to, _ := url.Parse(away.Header().Get("Location"))
		r := httptest.NewRequest(http.MethodGet, "/cb?code=x&state="+url.QueryEscape(to.Query().Get("state")), nil)
		if sameBrowser {
			r.AddCookie(away.Result().Cookies()[0])
		}
		w := httptest.NewRecorder()
		s.handleGitHubCallback(w, r.WithContext(context.WithValue(r.Context(), providerEmailKey{}, email)))
		for _, c := range w.Result().Cookies() {
			if c.Name == adminSessionCookie {
				return w.Code, c
			}
		}
		return w.Code, nil
	}
	if code, cookie := signIn("someone@example.test", true); code != 403 || cookie != nil {
		t.Fatalf("not on the list: %d", code)
	}
	if code, cookie := signIn("boss@example.test", false); code != 403 || cookie != nil {
		t.Fatalf("another browser: %d", code)
	}
	code, cookie := signIn("boss@example.test", true)
	if code != 302 || cookie == nil {
		t.Fatalf("named administrator: %d", code)
	}
	if w := serve(s, "GET", "/admin/me", nil, cookie); !strings.Contains(w.Body.String(), `"realm-admin"`) {
		t.Fatalf("role: %d %s", w.Code, w.Body)
	}
}

// A company provider may not verify addresses, so it names administrators by group only, and a revoked
// administrator loses a live sign-in at once.
func TestAdminAddressesNeedAVerifyingProvider(t *testing.T) {
	t.Setenv("BAP_ADMIN_EMAILS", "boss@example.test")
	s := durableFixture(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	state := adminStatePrefix + newSignedState(s.mcpKey("admin-signin"))
	r := httptest.NewRequest(http.MethodGet, "/admin/callback?state="+url.QueryEscape(state), nil)
	r.AddCookie(&http.Cookie{Name: adminStateCookie, Value: state})
	w := httptest.NewRecorder()
	s.finishAdminSignIn(w, r, "boss@example.test", "company", nil)
	if w.Code != 403 {
		t.Fatalf("a company sign-in by address: %d", w.Code)
	}
	cookie := &http.Cookie{Name: adminSessionCookie, Value: s.seal("admin-session", adminSession{Email: "Boss@example.test", Role: roleAdmin, Exp: time.Now().Add(time.Hour).Unix()})}
	if got := serve(s, "GET", "/admin/me", nil, cookie).Code; got != 200 {
		t.Fatalf("before revocation: %d", got)
	}
	s.sessionStore.RevokeUser("boss@example.test", "left")
	if got := serve(s, "GET", "/admin/me", nil, cookie).Code; got != 401 {
		t.Fatalf("after revocation: %d", got)
	}
}
