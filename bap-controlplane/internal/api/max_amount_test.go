package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func requireAmountRefusal(t *testing.T, status int, message string) {
	t.Helper()
	if status != http.StatusBadRequest && status != http.StatusForbidden {
		t.Fatalf("expected refusal of max_amount, got HTTP %d", status)
	}
	if !strings.Contains(strings.ToLower(message), "amount limits are not supported") {
		t.Fatal("refusal did not explain that amount limits are not supported")
	}
}

func requireAmountHTTPRefusal(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	requireAmountRefusal(t, w.Code, w.Body.String())
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"access_token", "token", "grant_id"} {
		if _, ok := body[field]; ok {
			t.Errorf("refusal included %s", field)
		}
	}
}

func TestIssueGrantRefusesMaxAmount(t *testing.T) {
	g := newGrantRun(t)
	scoped := *g.agent
	scoped.PublicKey = g.inst.PublicKey
	req := types.AcquireGrantRequest{
		AgentID: scoped.AgentID, BinaryHash: "hash", SessionID: "sess-x",
		Action: "HTTP:GET", Resource: "/orders/7",
		Constraints: &types.GrantConstraints{MaxAmount: 1},
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/grants", nil)
	resp, status, msg := g.s.issueGrant(r, &scoped, req, authz.ForInstance(g.inst.ID, g.inst.Parent, g.inst.Assurance))
	requireAmountRefusal(t, status, msg)
	if resp.Token != "" || resp.GrantID != "" {
		t.Fatal("refusal returned grant material")
	}
}

func TestTokenExchangeRefusesMaxAmount(t *testing.T) {
	g := newGrantRun(t)
	form := url.Values{
		"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {g.cred},
		"subject_token_type": {tokenTypeJWT}, "resource": {"https://gw.test"},
		"session_id":            {"sess-x"},
		"authorization_details": {`[{"type":"urn:bap:operation:v1","actions":["HTTP:GET"],"identifier":"/orders/7","limits":{"max_uses":2,"max_amount":50}}]`},
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	proof, err := jose.NewDPoP(g.instKey, http.MethodPost, g.s.minter.Issuer()+"/oauth2/token", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("DPoP", proof)
	proveHost(t, r, g.hostKey, g.cred)
	w := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(w, r)
	requireAmountHTTPRefusal(t, w)
}

func TestDelegationRefusesMaxAmount(t *testing.T) {
	g := newGrantRun(t)
	parent, _, inst, key := mintInstanceGrant(t, g.s, g.agent, nil, "sess-x", "HTTP:GET", "/orders/7", nil)
	w := delegateAs(t, g.s, g.agent, inst, key, parent, types.DelegateGrantRequest{
		ChildAgentID: g.agent.AgentID, Constraints: &types.GrantConstraints{MaxAmount: 1},
	})
	requireAmountHTTPRefusal(t, w)
}

func TestAgentBRefusedMaxAmountWithAgentAParent(t *testing.T) {
	g := newGrantRun(t)
	parent, _, agentA, _ := mintInstanceGrant(t, g.s, g.agent, []string{"HTTP:GET"}, "sess-x", "HTTP:GET", "/orders/7", nil)
	agentB := g.inst
	if agentA.ID == agentB.ID {
		t.Fatal("expected distinct agent instances")
	}
	scoped := *g.agent
	scoped.PublicKey = agentB.PublicKey
	req := types.AcquireGrantRequest{
		AgentID: scoped.AgentID, BinaryHash: "hash", SessionID: "sess-x",
		Action: "HTTP:GET", Resource: "/orders/7", Scopes: []string{"HTTP:GET"},
		ParentToken: parent, Constraints: &types.GrantConstraints{MaxAmount: 50},
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/grants", nil)
	resp, status, msg := g.s.issueGrant(r, &scoped, req, authz.ForInstance(agentB.ID, agentB.Parent, agentB.Assurance))
	requireAmountRefusal(t, status, msg)
	if resp.Token != "" || resp.GrantID != "" {
		t.Fatal("agent B received a grant using agent A's parent")
	}
}

func TestFederatedGrantRefusesMaxAmount(t *testing.T) {
	checkFederatedAmount(t, false)
}

func TestFederatedMaxAmountRefusedWhenSPIREDown(t *testing.T) {
	checkFederatedAmount(t, true)
}

func checkFederatedAmount(t *testing.T, outage bool) {
	t.Helper()
	const id = "spiffe://corp.test/worker"
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	s := durableFixture(t, t.TempDir())
	approveFederated(t, s, id)
	sign, key := workloadKey(t)
	key.Use = svid.KeyUse
	if outage {
		// A fresh cached bundle still authenticates the workload during a short outage.
		addr, stop := fakeBundleAPI(t, func() []jose.JWK { return []jose.JWK{key} })
		if err := s.refreshSPIREBundles(context.Background(), addr); err != nil {
			t.Fatal(err)
		}
		stop()
		if s.refreshSPIREBundles(context.Background(), addr) == nil {
			t.Fatal("expected the SPIRE bundle service to be down")
		}
	} else {
		s.SetFederatedBundles(map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}})
	}
	const details = `[{"type":"urn:bap:operation:v1","actions":["orders:read"],"identifier":"/orders/1","limits":{"max_amount":50}}]`
	w := exchangeAs(t, s, sign(id, s.minter.Issuer()), proofKey(t), details, "")
	requireAmountHTTPRefusal(t, w)
}
