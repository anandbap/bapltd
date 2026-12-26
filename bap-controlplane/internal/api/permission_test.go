package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestPermissionRefusalNamesTheLayer(t *testing.T) {
	s := setupTestServer()
	hostPub, _ := testPresenterKey(t)
	pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "layers", AgentName: "A", OwnerEmail: "alice@corp.test",
		PermittedScopes: []string{"HTTP:GET"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.registry.Enroll(pending.AgentID, "hash", hostPub, "host", "linux", "amd64", "inst-1")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := testPresenterKey(t)
	inst := testInstance(t, s, agent, pub, "")
	q := permissionQuery{inst: inst, action: "HTTP:GET", resource: "/orders/1", scopes: agent.PermittedScopes}
	want := func(name, layer string, q permissionQuery) {
		t.Helper()
		if got, reason := s.permissionRefusal(q); got != layer {
			t.Errorf("%s: layer %q (%s), want %q", name, got, reason, layer)
		}
	}
	want("approved", "", q)

	unbounded := q
	unbounded.action, unbounded.skipRules = "*", true
	want("unbounded action", layerScopes, unbounded)
	unnamed := q
	unnamed.action = ""
	want("no action", layerGrantRules, unnamed)
	mustEnforce := q
	mustEnforce.notEnforced = "rules must be enforced"
	want("rules off", layerGrantRules, mustEnforce)

	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	want("no matching rule", layerGrantRules, q)

	// The audit names the layer; the reason handed back to the caller does not.
	reason := s.grantRuleRefusal(inst, "HTTP:GET", "/orders/1")
	audited := 0
	for _, e := range s.auditStore.List(100) {
		if strings.Contains(e.Reason, "[layer: grant_rules]") {
			audited++
		}
	}
	if reason == "" || strings.Contains(reason, "[layer:") || audited != 1 {
		t.Errorf("reason %q, audit events %d", reason, audited)
	}

	for _, a := range s.policyStore.AgentApprovals() {
		if _, err := s.policyStore.DecideAgentApproval(a.ID, "block", 1, "", false); err != nil {
			t.Fatal(err)
		}
	}
	want("blocked role wins over a missing rule", layerRoleTrust, q)

	s.policyStore.SetKillSwitch(true)
	want("frozen", layerKillSwitch, q)
}

// Each path keeps its reply, and the audit gets one event that names the layer.
func TestEveryPathAuditsTheRefusingLayer(t *testing.T) {
	s, a, _ := readinessSessionFixture(t)
	parentToken, _, parent, parentKey := mintInstanceGrant(t, s, a.agent, []string{"HTTP:GET"}, "run-A", "HTTP:GET", "/orders/101/shipment-status", nil)
	in := testInstance(t, s, a.agent, a.agent.PublicKey, "")
	post := func(path string, body any, key ed25519.PrivateKey) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+a.credential)
		proof, _ := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+path, a.credential, time.Now())
		r.Header.Set("DPoP", proof)
		proveHost(t, r, a.key, a.credential)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	svid := func() *httptest.ResponseRecorder {
		return post("/api/v1/svid/jwt", map[string]any{"audience": []string{"https://gateway.example"}, "instance_id": in.ID}, a.key)
	}
	grant := func() *httptest.ResponseRecorder { return readinessAcquire(t, s, a, "run-A") }
	refused := func(name, layer, reply string, call func() *httptest.ResponseRecorder) {
		t.Helper()
		count := func() (n int) {
			for _, e := range s.auditStore.List(1000) {
				if strings.Contains(e.Reason, "[layer: ") {
					n++
				}
			}
			return n
		}
		before := count()
		w := call()
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), reply) || strings.Contains(w.Body.String(), "[layer:") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
		named := false
		for _, e := range s.auditStore.List(1000) {
			named = named || strings.Contains(e.Reason, "[layer: "+layer+"]")
		}
		if count() != before+1 || !named {
			t.Errorf("%s: %d new layer events, layer %s named: %v", name, count()-before, layer, named)
		}
	}

	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	if w := svid(); w.Code != http.StatusOK {
		t.Fatalf("an approved instance got no SVID with rules enforced: %d %s", w.Code, w.Body.String())
	}

	s.policyStore.SetKillSwitch(true)
	refused("grant, frozen", layerKillSwitch, "Fleet is frozen", grant)
	refused("svid, frozen", layerKillSwitch, "kill-switch is active", svid)
	refused("certificate, frozen", layerKillSwitch, "Fleet is frozen", func() *httptest.ResponseRecorder {
		return post("/api/v1/instances/db-certificate", map[string]any{"instance_id": in.ID}, a.key)
	})
	refused("delegation, frozen", layerKillSwitch, "Fleet is frozen", func() *httptest.ResponseRecorder {
		return delegateAs(t, s, a.agent, parent, parentKey, parentToken, types.DelegateGrantRequest{ChildAgentID: "child"})
	})
	s.policyStore.SetKillSwitch(false)

	// Last, because registering an instance approves its role again.
	for _, ap := range s.policyStore.AgentApprovals() {
		if _, err := s.policyStore.DecideAgentApproval(ap.ID, "block", 1, "", false); err != nil {
			t.Fatal(err)
		}
	}
	refused("svid, role blocked", layerRoleTrust, "not approved", svid)
	refused("grant, role blocked", layerRoleTrust, "not approved", grant)
}
