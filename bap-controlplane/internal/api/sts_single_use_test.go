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

// A grant is single-use unless it says otherwise, whether or not the caller asks for that.
func TestASignedGrantIsSpentByAnExchange(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	const sessionID = "sess-signed-grant"
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: sessionID, AppID: "antigravity"}); err != nil {
		t.Fatal(err)
	}
	token, _, _, err := s.minter.MintGrant(&types.RegisteredAgent{AgentID: "a", AppID: "antigravity", Status: types.StatusActive, PermittedScopes: []string{"*"}},
		"", []string{"repo:push"}, sessionID, "repo:push", "/repo", nil, "v1", "urn:bap:gateway")
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(subject string) int {
		form := url.Values{"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {subject},
			"session_id": {sessionID}, "audience": {"github"}, "scope": {"repo:push"}}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/sts/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", "Bearer admin-secret-test")
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := exchange(token); code != http.StatusOK {
		t.Fatalf("first exchange: %d", code)
	}
	if code := exchange(token); code != http.StatusUnauthorized {
		t.Fatalf("second exchange of a single-use grant: %d", code)
	}
	if code := exchange(token[:len(token)-4] + "AAAA"); code != http.StatusBadRequest {
		t.Fatalf("an altered token: %d", code)
	}
}
