package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func revocationGrant(t *testing.T) (*Server, mcpGrant) {
	t.Helper()
	s := mcpFixture(t, t.TempDir(), "https://idp.invalid")
	sum := sha256.Sum256([]byte("verifier"))
	return s, mcpGrant{Subject: "agent-a", Email: "a@example.test", ID: "code-a", Groups: []string{"developers"},
		mcpRequest: mcpRequest{ClientID: "demo", Resource: mcpTestResource, RedirectURI: "http://127.0.0.1/callback",
			Challenge: base64.RawURLEncoding.EncodeToString(sum[:]), Expires: time.Now().Add(time.Minute).Unix()}}
}

func assertMCPActive(t *testing.T, s *Server, tok string, want bool) {
	t.Helper()
	w := httptest.NewRecorder()
	s.introspectMCP(w, tok, "read_file")
	var result map[string]any
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result["active"] != want {
		t.Errorf("active = %v, want %v", result["active"], want)
	}
}

func TestMCPTokenInactiveAfterUserRevoked(t *testing.T) {
	for _, id := range []string{"agent-a", "a@example.test"} {
		s, g := revocationGrant(t)
		tok := mcpTokenPrefix + s.seal("token", g)
		assertMCPActive(t, s, tok, true)
		s.sessionStore.RevokeUser(id, "test")
		assertMCPActive(t, s, tok, false)
	}
}

func TestMCPTokenNotIssuedToRevokedUser(t *testing.T) {
	for _, id := range []string{"agent-a", "a@example.test"} {
		s, g := revocationGrant(t)
		code := s.seal("code", g)
		s.sessionStore.RevokeUser(id, "test")
		w := serve(s, "POST", "/oauth2/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {"verifier"},
			"client_id": {g.ClientID}, "redirect_uri": {g.RedirectURI}, "resource": {g.Resource},
		}, nil)
		if w.Code != 400 && w.Code != 403 {
			t.Errorf("revoked %s received HTTP %d", id, w.Code)
		}
	}
}

func TestMCPTokenStillActiveForOtherUser(t *testing.T) {
	s, a := revocationGrant(t)
	b := a
	b.ID, b.Subject, b.Email = "code-b", "agent-b", "b@example.test"
	ta, tb := s.seal("token", a), s.seal("token", b)
	s.sessionStore.RevokeUser(a.Email, "test")
	assertMCPActive(t, s, tb, true)
	assertMCPActive(t, s, ta, false)
}

func TestMCPRefusesWhenSessionStoreDown(t *testing.T) {
	s, g := revocationGrant(t)
	tok := s.seal("token", g)
	s.sessionStore = nil
	assertMCPActive(t, s, tok, false)
}
