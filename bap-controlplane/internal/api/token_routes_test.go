package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

func stsRequest(subject string) types.RFC8693TokenExchangeRequest {
	return types.RFC8693TokenExchangeRequest{GrantType: types.RFC8693GrantTypeTokenExchange,
		SubjectToken: subject, Audience: "github", Scope: "repo:read"}
}

func bindRequest(tokenID, sessionID string) types.BindSaaSTokenRequest {
	return types.BindSaaSTokenRequest{Provider: "salesforce", TokenID: tokenID, SessionID: sessionID,
		AgentID: "claimed-agent", UserEmail: "claimed@example.test", Scopes: []string{"crm:read"}, TTLSeconds: 600}
}

func verifyRequest(tokenID, sessionID string) types.VerifySaaSTokenRequest {
	return types.VerifySaaSTokenRequest{TokenID: tokenID, CallerSessionID: sessionID, RequestedScope: "crm:read"}
}

func startSessions(t *testing.T, s *Server, sessions map[string]string) {
	t.Helper()
	for id, instance := range sessions {
		if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: id, AppID: "claude-code", InstanceID: instance}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTokenRoutesRequireACredential(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a"})
	if _, err := s.saasTokenMgr.BindToken("salesforce", "tok-existing", "sess-mine", "agent", "owner@example.test", []string{"crm:read"}, 0); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]any{
		"/api/v1/sts/token":          stsRequest("sess-mine"),
		"/api/v1/oauth/token":        stsRequest("sess-mine"),
		"/oauth/token":               stsRequest("sess-mine"),
		"/api/v1/saas/tokens/bind":   bindRequest("tok-new", "sess-mine"),
		"/api/v1/saas/tokens/verify": verifyRequest("tok-existing", "sess-mine"),
	} {
		for _, token := range []string{"", "forged"} {
			headers := map[string]string{}
			if token != "" {
				headers["Authorization"] = "Bearer " + token
			}
			if w := call(s, http.MethodPost, path, body, headers); w.Code != http.StatusUnauthorized {
				t.Errorf("%s with %q: %d %s", path, token, w.Code, w.Body.String())
			}
		}
	}
	if got := len(s.saasTokenMgr.ListBindings()); got != 1 {
		t.Fatalf("refused callers created bindings: %d", got)
	}
}

func TestTokensAreOnlyForTheCallersOwnSessions(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	preW := settingsCall(s, http.MethodPost, "/api/v1/agents/pre-register", types.PreRegisterRequest{
		AppID: "claude-code", OwnerEmail: "claude-code@company.internal", AgentName: "claude-code",
		EnvProfile: types.ProfileProd, AllowedBinaryHashes: []string{"good-hash"},
		PermittedScopes: []string{"repo:read", "crm:read"},
	}, true)
	var pre types.PreRegisterResponse
	if err := json.Unmarshal(preW.Body.Bytes(), &pre); err != nil || pre.Code == "" {
		t.Fatalf("pre-register failed: %d %s", preW.Code, preW.Body.String())
	}
	regW := settingsCall(s, http.MethodPost, "/api/v1/agents/register", types.RegisterEdgeRequest{
		Code: pre.Code, BinaryHash: "good-hash", Hostname: "workstation-a", OS: "windows", Arch: "amd64", InstanceID: "workstation-a", AssetID: "asset-a",
	}, false)
	var reg types.RegisterEdgeResponse
	if err := json.Unmarshal(regW.Body.Bytes(), &reg); err != nil || reg.SessionToken == "" {
		t.Fatalf("register failed: %d %s", regW.Code, regW.Body.String())
	}
	token := reg.SessionToken
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b", "sess-closed": "workstation-a"})
	if err := s.sessionStore.End("sess-closed", "done"); err != nil {
		t.Fatal(err)
	}

	for subject, want := range map[string]int{"sess-mine": 200, "sess-theirs": 403, "sess-closed": 403, "sess-unknown": 403} {
		if w := call(s, http.MethodPost, "/api/v1/sts/token", stsRequest(subject), mine); w.Code != want {
			t.Errorf("exchange for %s: %d, want %d: %s", subject, w.Code, want, w.Body.String())
		}
	}
	// A session ID beside an arbitrary subject token is held to the same rule.
	beside := stsRequest("anything")
	beside.SessionID = "sess-theirs"
	if w := call(s, http.MethodPost, "/api/v1/sts/token", beside, mine); w.Code != 403 {
		t.Errorf("session beside the subject token: %d %s", w.Code, w.Body.String())
	}
	if w := settingsCall(s, http.MethodPost, "/api/v1/sts/token", stsRequest("sess-unknown"), true); w.Code != 403 {
		t.Errorf("administrator, unknown session: %d %s", w.Code, w.Body.String())
	}

	for sessionID, want := range map[string]int{"sess-theirs": 403, "sess-closed": 403, "sess-unknown": 403} {
		if w := call(s, http.MethodPost, "/api/v1/saas/tokens/bind", bindRequest("tok-"+sessionID, sessionID), mine); w.Code != want {
			t.Errorf("bind to %s: %d, want %d", sessionID, w.Code, want)
		}
	}
	w := call(s, http.MethodPost, "/api/v1/saas/tokens/bind", bindRequest("tok-mine", "sess-mine"), mine)
	var binding authz.SaaSTokenBinding
	if err := json.Unmarshal(w.Body.Bytes(), &binding); err != nil || w.Code != 201 {
		t.Fatalf("bind: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if binding.BoundAgentID != claims.AgentID || binding.BoundUserEmail != claims.UserEmail {
		t.Fatalf("the caller chose whose binding this is: %+v", binding)
	}

	if _, err := s.saasTokenMgr.BindToken("salesforce", "tok-theirs", "sess-theirs", "agent", "owner@example.test", []string{"crm:read"}, 0); err != nil {
		t.Fatal(err)
	}
	if w := call(s, http.MethodPost, "/api/v1/saas/tokens/verify", verifyRequest("tok-theirs", "sess-theirs"), mine); w.Code != 403 {
		t.Errorf("verify in another workstation's session: %d %s", w.Code, w.Body.String())
	}
	if w := call(s, http.MethodPost, "/api/v1/saas/tokens/verify", verifyRequest("tok-mine", "sess-mine"), mine); w.Code != 200 {
		t.Errorf("verify in own session: %d %s", w.Code, w.Body.String())
	}
}

func TestSaaSBindingCannotBeReplacedOrOutliveItsLimit(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	startSessions(t, s, map[string]string{"sess-one": "workstation-a", "sess-two": "workstation-b"})
	bind := func(body types.BindSaaSTokenRequest) int {
		return settingsCall(s, http.MethodPost, "/api/v1/saas/tokens/bind", body, true).Code
	}
	long := bindRequest("tok-long", "sess-one")
	long.TTLSeconds = 901
	if code := bind(long); code != 400 {
		t.Errorf("long lifetime: %d", code)
	}
	if code := bind(bindRequest("tok", "sess-one")); code != 201 {
		t.Fatalf("bind: %d", code)
	}
	if err := s.saasTokenMgr.RevokeToken("tok", "test"); err != nil {
		t.Fatal(err)
	}
	for _, sessionID := range []string{"sess-one", "sess-two"} {
		if code := bind(bindRequest("tok", sessionID)); code != 409 {
			t.Errorf("bound again to %s: %d", sessionID, code)
		}
	}
	if w := settingsCall(s, http.MethodPost, "/api/v1/saas/tokens/verify", verifyRequest("tok", "sess-one"), true); w.Code != 403 {
		t.Errorf("revoked token verified: %d %s", w.Code, w.Body.String())
	}
}
