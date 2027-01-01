package api

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func consoleMCP(resources ...string) map[string]any {
	list := []any{}
	for _, res := range resources {
		list = append(list, map[string]any{"resource": res, "name": "Demo", "allow": []any{map[string]any{"groups": []string{"developers"}, "tools": []string{"read_file"}}}})
	}
	return map[string]any{"resources": list, "clients": []any{map[string]any{"client_id": "demo", "client_name": "Demo client", "redirect_uris": []string{"http://127.0.0.1/callback"}}}}
}

func consentPath() string {
	sum := sha256.Sum256([]byte("a-verifier-that-is-long-enough-for-pkce-0123456789"))
	return "/oauth2/authorize?" + url.Values{"response_type": {"code"}, "client_id": {"demo"}, "redirect_uri": {"http://127.0.0.1:5555/callback"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "resource": {mcpTestResource}}.Encode()
}

func mcpConsole(t *testing.T) *Server {
	t.Helper()
	clearSetupFiles(t)
	t.Setenv("BAP_MCP_CONFIG", "")
	s := auditedFixture(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.invalid", ClientID: "bap", ClaimGroups: "groups"})
	return s
}

func TestMCPServerAddedInTheConsoleWorksWithoutARestart(t *testing.T) {
	s := mcpConsole(t)
	if w := serve(s, "GET", consentPath(), nil, nil); w.Code != http.StatusNotFound {
		t.Fatalf("before: %d", w.Code)
	}
	if w := setupPut(s, "mcp", 0, consoleMCP(mcpTestResource)); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := serve(s, "GET", consentPath(), nil, nil); w.Code != http.StatusOK {
		t.Fatalf("after: %d %s", w.Code, w.Body.String())
	}
}

func TestRemovedMCPServerRefusesItsOldTokens(t *testing.T) {
	s := mcpConsole(t)
	if w := setupPut(s, "mcp", 0, consoleMCP(mcpTestResource)); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	token := mcpTokenPrefix + s.seal("token", mcpGrant{Subject: "user-1", Email: "dev@example.test", ID: "one", Groups: []string{"developers"},
		mcpRequest: mcpRequest{ClientID: "demo", Resource: mcpTestResource, Expires: time.Now().Add(time.Minute).Unix()}})
	assertMCPActive(t, s, token, true)
	if w := setupPut(s, "mcp", 1, consoleMCP()); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}
	assertMCPActive(t, s, token, false)
}

func TestConsoleMCPIsCheckedLikeTheFile(t *testing.T) {
	s := mcpConsole(t)
	if w := setupPut(s, "mcp", 0, consoleMCP("http://elsewhere.example/mcp")); w.Code != http.StatusBadRequest {
		t.Fatalf("an http server that is not localhost: %d %s", w.Code, w.Body.String())
	}
}
