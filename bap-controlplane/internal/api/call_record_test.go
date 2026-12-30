package api

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// grantRun is one enrolled host with a session and a running instance.
type grantRun struct {
	s       *Server
	agent   *types.RegisteredAgent
	hostKey ed25519.PrivateKey
	cred    string
	inst    *instances.Instance
	instKey ed25519.PrivateKey
}

func newGrantRun(t *testing.T) *grantRun {
	t.Helper()
	s, agent, hostKey := oauthFixture(t)
	agent.PermittedScopes = []string{"*"}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	return &grantRun{s: s, agent: agent, hostKey: hostKey, cred: cred, inst: testInstance(t, s, agent, pub, ""), instKey: key}
}

func (g *grantRun) exchange(t *testing.T, action, resource string) (int, string) {
	t.Helper()
	form := url.Values{
		"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {g.cred},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "resource": {"https://gw.test"},
		"authorization_details": {`[{"type":"urn:bap:operation:v1","actions":["` + action + `"],"identifier":"` + resource + `"}]`},
		"session_id":            {"sess-x"},
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	proof, _ := jose.NewDPoP(g.instKey, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
	r.Header.Set("DPoP", proof)
	proveHost(t, r, g.hostKey, g.cred)
	w := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func grantRecords(s *Server) []audit.Event {
	var out []audit.Event
	for _, e := range s.auditStore.List(1000) {
		if e.IsGrantRecord() {
			out = append(out, e)
		}
	}
	return out
}

func TestAnIssuedGrantIsRecordedWithItsActionAndResource(t *testing.T) {
	g := newGrantRun(t)
	code, body := g.exchange(t, "HTTP:GET", "/orders/7")
	if code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	got := grantRecords(g.s)
	if len(got) != 1 {
		t.Fatalf("want one grant record, got %d", len(got))
	}
	e := got[0]
	if e.Decision != "ALLOW" || e.GrantID == "" || e.CanonicalAction != "HTTP:GET" || e.CanonicalResource != "/orders/7" {
		t.Fatalf("record: %+v", e)
	}
	if e.SPIFFEID != g.inst.ID || e.UserEmail != "alice@corp.test" || e.PolicyVersion == "" || e.GrantExpires == "" || e.GrantMaxUses != 1 {
		t.Fatalf("who and bounds: %+v", e)
	}
	if e.ApprovalDetail != "no rule: rules are not enforced" {
		t.Fatalf("allowed by: %q", e.ApprovalDetail)
	}
}

func TestARefusedGrantIsRecordedOnceForEachCause(t *testing.T) {
	for name, set := range map[string]func(*grantRun){
		"grant rule": func(g *grantRun) {
			if _, err := g.s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
				t.Fatal(err)
			}
		},
		"frozen fleet": func(g *grantRun) { g.s.policyStore.SetKillSwitch(true) },
		"host scopes":  func(g *grantRun) { g.agent.PermittedScopes = []string{"nothing:here"} },
	} {
		g := newGrantRun(t)
		set(g)
		if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code == http.StatusOK {
			t.Fatalf("%s: issued %s", name, body)
		}
		got := grantRecords(g.s)
		if len(got) != 1 || got[0].Decision != "DENY" || got[0].Reason == "" ||
			got[0].CanonicalAction != "HTTP:GET" || got[0].CanonicalResource != "/orders/7" {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

func TestADelegatedGrantRecordsItsChain(t *testing.T) {
	g := newGrantRun(t)
	code, body := g.exchange(t, "HTTP:GET", "/orders/7")
	if code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	token := strings.Split(strings.SplitAfter(body, `"access_token":"`)[1], `"`)[0]
	w := delegateAs(t, g.s, g.agent, g.inst, g.instKey, token, types.DelegateGrantRequest{ChildAgentID: g.agent.AgentID})
	if w.Code != http.StatusOK {
		t.Fatalf("delegate: %d %s", w.Code, w.Body.String())
	}
	got := grantRecords(g.s)
	child := got[len(got)-1]
	if child.Decision != "ALLOW" || !slices.Equal(child.Lineage, []string{g.inst.ID, child.InstanceID}) || child.InstanceID == g.inst.ID {
		t.Fatalf("chain: %+v", child)
	}
}

func TestAWorkstationCannotWriteAGrantRecord(t *testing.T) {
	for _, source := range []string{"controlplane-grants", "grant_consume", "resource_authorization", "bap-gateway-pep", " ControlPlane-Admin"} {
		if !isControlSource(source) {
			t.Errorf("%q is accepted from a workstation", source)
		}
	}
	if isControlSource("claude-code") {
		t.Error("an agent's own source is renamed")
	}
}

func TestARuleRemembersWhoAddedIt(t *testing.T) {
	g := newGrantRun(t)
	save := func(rules string) policy.GrantRules {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/policy/settings", strings.NewReader(`{"grant_rules":{"enforce":true,"rules":[`+rules+`]}}`))
		w := httptest.NewRecorder()
		serveAsAdmin(g.s, w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("save: %d %s", w.Code, w.Body.String())
		}
		return g.s.policyStore.GrantRules()
	}
	first := save(`{"agent_type":"*","action":"HTTP:GET","resource":"/orders/*","months":1,"added_by":"mallory"}`)
	if first.Rules[0].AddedBy != "admin token" {
		t.Fatalf("added by %q", first.Rules[0].AddedBy)
	}
	again := save(`{"agent_type":"*","action":"HTTP:GET","resource":"/orders/*","added_by":"mallory"}`)
	if again.Rules[0].AddedBy != "admin token" {
		t.Fatalf("after saving again: %q", again.Rules[0].AddedBy)
	}
	if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	got := grantRecords(g.s)
	if want := "rule: * HTTP:GET /orders/*, added by admin token"; got[len(got)-1].ApprovalDetail != want {
		t.Fatalf("allowed by %q", got[len(got)-1].ApprovalDetail)
	}
}

func TestIngestKeepsTheGatewaysGrantID(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-ingest", true)
	token := strings.Repeat("t", 40)
	if err := s.SetTelemetrySecurity(token); err != nil {
		t.Fatal(err)
	}
	body := `{"event_id":"ev-pep-1","source":"x","decision":"allow","grant_id":"grant-7","canonical_action":"HTTP:GET","canonical_resource":"/orders/7","exit_code":201}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/audit/ingest", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	got := s.auditStore.List(1)[0]
	if got.Source != "bap-gateway-pep" || got.GrantID != "grant-7" || got.CanonicalAction != "HTTP:GET" || got.ExitCode != 201 {
		t.Fatalf("stored: %+v", got)
	}
}
