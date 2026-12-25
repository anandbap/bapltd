package api

import (
	"net/http"
	"net/url"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

func TestAdministratorsSignInByGroup(t *testing.T) {
	t.Setenv("BAP_ADMIN_GROUPS", "platform")
	t.Setenv("BAP_VIEWER_GROUPS", "auditors")
	signIn := func(groups ...string) (*Server, int, *http.Cookie) {
		var nonce string
		idp := fakeIdP(t, &nonce, groups)
		s := durableFixture(t, t.TempDir())
		s.SetOIDCConfig(types.OIDCConfig{IssuerURL: idp.URL, ClientID: "bap"})
		s.auditStore = audit.NewStore()
		away := serve(s, "GET", "/admin/signin", nil, nil)
		if away.Code != 302 {
			t.Fatalf("signin: %d %s", away.Code, away.Body.String())
		}
		to, _ := url.Parse(away.Header().Get("Location"))
		nonce = to.Query().Get("nonce")
		state := url.QueryEscape(to.Query().Get("state"))
		if w := serve(s, "GET", "/admin/callback?code=x&state="+state, nil, nil); w.Code != 403 {
			t.Fatalf("callback in another browser: %d", w.Code)
		}
		back := serve(s, "GET", "/admin/callback?code=x&state="+state, nil, away.Result().Cookies()[0])
		for _, c := range back.Result().Cookies() {
			if c.Name == adminSessionCookie {
				return s, back.Code, c
			}
		}
		return s, back.Code, nil
	}
	read, change := "/api/v1/inspector/data", "/api/v1/auth/stream-ticket"
	recorded := func(s *Server) (n int) {
		for _, e := range s.auditStore.List(1000) {
			if e.Executable == "admin.request" && e.UserEmail == "dev@example.test" {
				n++
			}
		}
		return n
	}

	s, code, cookie := signIn("platform")
	if code != 302 || cookie == nil {
		t.Fatalf("admin sign-in: %d", code)
	}
	if a, b := serve(s, "GET", read, nil, cookie).Code, serve(s, "POST", change, url.Values{}, cookie).Code; a != 200 || b != 200 {
		t.Fatalf("an admin got %d reading and %d changing", a, b)
	}
	if n := recorded(s); n != 1 {
		t.Fatalf("changes recorded under the admin's name: %d, want 1", n)
	}

	s, _, cookie = signIn("auditors")
	if a, b := serve(s, "GET", read, nil, cookie).Code, serve(s, "POST", change, url.Values{}, cookie).Code; a != 200 || b == 200 {
		t.Fatalf("a viewer got %d reading and %d changing", a, b)
	}
	for _, path := range []string{"/api/v1/saas/tokens", "/api/v1/sts/tokens", "/api/v1/sts/inspector"} {
		if code := serve(s, "GET", path, nil, cookie).Code; code == 200 {
			t.Errorf("a viewer read %s", path)
		}
	}
	altered := &http.Cookie{Name: adminSessionCookie, Value: cookie.Value + "x"}
	if w := serve(s, "GET", read, nil, altered); w.Code == 200 {
		t.Fatal("an altered session was accepted")
	}

	if _, code, cookie := signIn("sales"); code != 403 || cookie != nil {
		t.Fatalf("someone in neither group: %d", code)
	}
}
