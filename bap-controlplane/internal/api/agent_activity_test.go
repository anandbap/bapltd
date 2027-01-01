package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestWatchModeSeesGrantsFromTokenExchange(t *testing.T) {
	s, agent, hostKey := oauthFixture(t)
	s.agentActivity = newAgentActivity(nil)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	testInstance(t, s, agent, pub, "")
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
	if w.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", w.Code, w.Body.String())
	}
	calls, suggested := s.agentActivity.snapshot(nil)
	want := policy.GrantRule{AgentType: "test", Action: "HTTP:GET", Resource: "/orders/*"}
	if len(calls) != 1 || len(suggested) != 1 || suggested[0].GrantRule != want {
		t.Fatalf("calls %+v, suggested %+v", calls, suggested)
	}
}

func TestWatchModeObservationsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	open := func() *agentActivity {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		a := newAgentActivity(db)
		if a.db == nil {
			t.Fatal("observations are not persisted")
		}
		return a
	}
	rule := policy.GrantRule{AgentType: "support", Action: "orders.read", Resource: "/orders/*"}
	first := open()
	first.observe(rule)
	first.observe(rule)
	second := open()
	if _, got := second.snapshot(nil); len(got) != 1 || got[0].GrantRule != rule || got[0].Seen != 2 {
		t.Fatalf("after a restart: %+v", got)
	}
	second.observe(rule)
	if _, got := open().snapshot(nil); len(got) != 1 || got[0].Seen != 3 {
		t.Fatalf("after a second restart: %+v", got)
	}
}

func TestSuggestedResource(t *testing.T) {
	for in, want := range map[string]string{
		"/orders":             "/orders",
		"/orders/1001":        "/orders/*",
		"/orders/1001/refund": "/orders/*",
		"/orders/1001?full=1": "/orders/*",
		"/users/7f9c24e8-3b12-4fef-91e0-56c2d5a1b7aa/keys": "/users/*",
		"/customers/alice": "/customers/alice",
		"/2024":            "/2024",
		"/orders/*":        "",
		"*":                "",
		"":                 "",
	} {
		if got := suggestedResource(in); got != want {
			t.Errorf("suggestedResource(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWatchThenApproveRefusesWhatWasNeverSeen(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	s.agentActivity = newAgentActivity(nil)
	pub, _ := testPresenterKey(t)
	approveProgram(t, s, "support", "fp-support")
	inst, err := s.instances.Register(instances.Request{Host: "host", Definition: "support", Fingerprint: "fp-support",
		JKT: authz.PresenterJKT(pub), PublicKey: pub, Claim: instances.AssuranceProcess})
	if err != nil {
		t.Fatal(err)
	}
	try := func(action, resource string) string {
		reason := s.grantRuleRefusal(inst, action, resource)
		s.recordAgentCall(inst, action, resource, "", reason, nil)
		return reason
	}
	overview := func() (out struct {
		Enforce   bool               `json:"enforce"`
		Rules     []policy.GrantRule `json:"rules"`
		Suggested []suggestedRule    `json:"suggested"`
		Calls     []agentCall        `json:"calls"`
	}) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/agents/overview", nil)
		r.Header.Set("Authorization", "Bearer test-admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("overview: %d %s", w.Code, w.Body.String())
		}
		return out
	}

	for _, c := range [][2]string{{"orders.read", "/orders/1001"}, {"orders.read", "/orders/1002"}, {"orders.refund", "/orders/1001/refund"}} {
		if reason := try(c[0], c[1]); reason != "" {
			t.Fatalf("watch mode refused %v: %s", c, reason)
		}
	}
	watched := overview()
	if len(watched.Suggested) != 2 || watched.Suggested[0].Seen != 2 || len(watched.Calls) != 3 {
		t.Fatalf("after watching: %+v", watched)
	}

	var rules []policy.GrantRule
	for _, sug := range watched.Suggested {
		rules = append(rules, sug.GrantRule)
	}
	if w := setGrantRules(t, s, "test-admin", policy.GrantRules{Enforce: true, Rules: rules}); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if reason := try("orders.read", "/orders/9999"); reason != "" {
		t.Fatalf("what was approved is refused: %s", reason)
	}
	if try("orders.delete", "/orders/1001") == "" {
		t.Fatal("an action that was never seen while watching was allowed")
	}
	after := overview()
	if !after.Enforce || len(after.Suggested) != 0 || after.Calls[0].Allowed {
		t.Fatalf("after approving, and with a refused call: %+v", after)
	}
}

func TestAgentOverviewNeedsTheAdministrator(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	for _, token := range []string{"", "wrong"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/agents/overview", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
			t.Fatalf("token %q read the overview: %d", token, w.Code)
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agents/app.js", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/api/v1/admin/agents/overview") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("roles script: %d", w.Code)
	}
}
