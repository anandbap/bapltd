package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func setGrantRules(t *testing.T, s *Server, token string, rules policy.GrantRules) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"grant_rules": rules})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/policy/settings", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestGrantRulesDecideWhatAnAgentTypeMayBeGranted(t *testing.T) {
	s, agent, hostKey := oauthFixture(t)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	inst := testInstance(t, s, agent, pub, "") // agent type "test"
	exchange := func() (int, string) {
		form := url.Values{
			"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {cred},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "resource": {"https://gw.test"},
			"authorization_details": {`[{"type":"urn:bap:operation:v1","actions":["HTTP:GET"],"identifier":"/orders/7"}]`},
			"session_id":            {"sess-x"},
		}
		r := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		proof, _ := jose.NewDPoP(key, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
		r.Header.Set("DPoP", proof)
		proveHost(t, r, hostKey, cred)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out.AccessToken != "" {
			return w.Code, out.AccessToken
		}
		return w.Code, w.Body.String()
	}
	rules := func(agentType string) policy.GrantRules {
		return policy.GrantRules{Enforce: true, Rules: []policy.GrantRule{{AgentType: agentType, Action: "HTTP:GET", Resource: "/orders/*"}}}
	}

	if w := setGrantRules(t, s, "not-the-admin", rules("test")); w.Code != http.StatusUnauthorized {
		t.Fatalf("rules set without admin: %d %s", w.Code, w.Body.String())
	}
	if w := setGrantRules(t, s, "oauth-admin", rules("someone-else")); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	if code, body := exchange(); code != http.StatusForbidden || !strings.Contains(body, "grant rules") {
		t.Fatalf("a type no rule names must be refused: %d %s", code, body)
	}
	if w := setGrantRules(t, s, "oauth-admin", rules("test")); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	code, token := exchange()
	if code != http.StatusOK {
		t.Fatalf("an allowed type must be granted: %d %s", code, token)
	}

	if w := setGrantRules(t, s, "oauth-admin", policy.GrantRules{Enforce: true}); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	if _, err := s.minter.Verify(token); err == nil {
		t.Fatal("removing the rule must revoke the grant it allowed")
	}
	if code, body := exchange(); code != http.StatusForbidden {
		t.Fatalf("after removal: %d %s", code, body)
	}
	if inst.Definition != "test" {
		t.Fatal("unexpected fixture")
	}
}

func TestGrantRulesApplyToSubagents(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	root := &types.RegisteredAgent{AgentID: "root", AppID: "claude-code", AgentName: "root", PermittedScopes: []string{"fs:read", "exec"}}
	parentToken, _, parent, parentKey := mintInstanceGrant(t, s, root, []string{"fs:read"}, "sess-root", "exec", "/workspace/*", nil)
	req := types.DelegateGrantRequest{ChildAgentID: "child", ChildAppID: "claude-subagent", SessionID: "sess-child",
		RequestedScopes: []string{"fs:read"}, Action: "exec", Resource: "/workspace/src/*", TTLMins: 5}

	if w := setGrantRules(t, s, "test-admin", policy.GrantRules{Enforce: true}); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	if w := delegateAs(t, s, root, parent, parentKey, parentToken, req); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "grant rules") {
		t.Fatalf("delegation must obey the rules: %d %s", w.Code, w.Body.String())
	}
	allow := policy.GrantRules{Enforce: true, Rules: []policy.GrantRule{{AgentType: "test", Action: "exec", Resource: "/workspace/*"}}}
	if w := setGrantRules(t, s, "test-admin", allow); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	w := delegateAs(t, s, root, parent, parentKey, parentToken, req)
	if w.Code != http.StatusOK {
		t.Fatalf("allowed delegation: %d %s", w.Code, w.Body.String())
	}
	var child types.DelegateGrantResponse
	if err := json.Unmarshal(w.Body.Bytes(), &child); err != nil || child.Token == "" {
		t.Fatalf("delegation response: %v %s", err, w.Body.String())
	}
	if w := setGrantRules(t, s, "test-admin", policy.GrantRules{Enforce: true}); w.Code != http.StatusOK {
		t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
	}
	if _, err := s.minter.Verify(child.Token); err == nil {
		t.Fatal("removing the rule must revoke the subagent's grant")
	}
}
