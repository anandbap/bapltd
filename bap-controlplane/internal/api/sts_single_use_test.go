package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

// A used single-use token is recorded in the database, so a restarted node, like any other node on
// that database, still refuses it.
func TestASingleUseTokenStaysUsedAfterARestart(t *testing.T) {
	dir := t.TempDir()
	const sessionID = "sess-single-use-restart"
	exchange := func(s *Server) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {sessionID},
			"audience": {"github"}, "scope": {"repo:push"}, "max_uses": {"1"}}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/sts/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", "Bearer admin-secret-test")
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	first := durableFixture(t, dir)
	if _, err := first.sessionStore.Start(session.SessionStartRequest{SessionID: sessionID, AppID: "antigravity"}); err != nil {
		t.Fatal(err)
	}
	if w := exchange(first); w.Code != http.StatusOK {
		t.Fatalf("first use: %d %s", w.Code, w.Body)
	}
	if w := exchange(first); w.Code != http.StatusUnauthorized {
		t.Fatalf("second use on the same node: %d %s", w.Code, w.Body)
	}
	if w := exchange(durableFixture(t, dir)); w.Code != http.StatusUnauthorized {
		t.Fatalf("second use after a restart: %d %s", w.Code, w.Body)
	}
}
