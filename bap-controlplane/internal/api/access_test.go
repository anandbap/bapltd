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

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestAnExitedAgentCanBeDecidedForAndARevokedOneCannot(t *testing.T) {
	t.Setenv("BAP_ADMIN_EMAILS", "boss@example.test")
	s, a, b := readinessSessionFixture(t)
	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	send := func(path string, body any, set func(*http.Request)) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:50000"
		set(r)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	const resource = "/orders/101/shipment-status"
	ask := func(host readinessAgent, instanceID string, key ed25519.PrivateKey) access.Request {
		t.Helper()
		const path = "/api/v1/instances/access-requests"
		w := send(path, map[string]any{"instance_id": instanceID, "action": "HTTP:GET", "resource": resource, "purpose": "month end"}, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+host.credential)
			proof, _ := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+path, host.credential, time.Now())
			r.Header.Set("DPoP", proof)
			proveHost(t, r, host.key, host.credential)
		})
		var filed access.Request
		if err := json.Unmarshal(w.Body.Bytes(), &filed); err != nil || w.Code != http.StatusOK {
			t.Fatalf("request: %d %s", w.Code, w.Body.String())
		}
		return filed
	}
	approve := func(id string) int {
		return send("/api/v1/access-requests/"+id+"/decide", map[string]any{"approve": true, "minutes": 1}, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: adminSessionCookie,
				Value: s.seal("admin-session", adminSession{Email: "boss@example.test", Role: roleAdmin, Exp: time.Now().Add(adminSessionTime).Unix()})})
		}).Code
	}

	first := testInstance(t, s, a.agent, a.agent.PublicKey, "")
	filed := ask(a, first.ID, a.key)
	if _, _, err := s.instances.EndSubtree(first.ID); err != nil {
		t.Fatal(err)
	}
	if code := approve(filed.ID); code != http.StatusOK {
		t.Fatalf("approve after exit: %d", code)
	}
	pub, key := testPresenterKey(t)
	second := testInstance(t, s, a.agent, pub, "")
	if got := ask(a, second.ID, key); got.ID != filed.ID || got.Status != access.Active || got.InstanceID != second.ID {
		t.Fatalf("the next run did not take it: %+v", got)
	}
	if reason := s.grantRuleRefusal(second, "HTTP:GET", resource); reason != "" {
		t.Fatalf("the next run is refused: %s", reason)
	}

	// Another host's request, so the access approved above does not already cover it.
	stopped := testInstance(t, s, b.agent, b.agent.PublicKey, "")
	left := ask(b, stopped.ID, b.key)
	if _, _, err := s.instances.RevokeSubtree(stopped.ID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if code := approve(left.ID); code != http.StatusConflict {
		t.Fatalf("approve for a revoked agent: %d", code)
	}
}

func TestApprovedAccessFillsOnlyAMissingPermit(t *testing.T) {
	t.Setenv("BAP_ADMIN_EMAILS", "boss@example.test")
	s, a, _ := readinessSessionFixture(t)
	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	const resource = "/orders/101/shipment-status"
	in := testInstance(t, s, a.agent, a.agent.PublicKey, "")
	childPub, childKey := testPresenterKey(t)
	child := testInstance(t, s, a.agent, childPub, in.ID)

	send := func(method, path string, body any, set func(*http.Request)) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:50000"
		set(r)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	post := func(path string, key ed25519.PrivateKey, body map[string]any) *httptest.ResponseRecorder {
		return send(http.MethodPost, path, body, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+a.credential)
			proof, _ := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+path, a.credential, time.Now())
			r.Header.Set("DPoP", proof)
			proveHost(t, r, a.key, a.credential)
		})
	}
	request := func(instanceID, resource string, key ed25519.PrivateKey) *httptest.ResponseRecorder {
		return post("/api/v1/instances/access-requests", key,
			map[string]any{"instance_id": instanceID, "action": "HTTP:GET", "resource": resource, "purpose": "month end"})
	}
	ask := func(key ed25519.PrivateKey) access.Request {
		t.Helper()
		w := request(in.ID, resource, key)
		if w.Code != http.StatusOK {
			t.Fatalf("request: %d %s", w.Code, w.Body.String())
		}
		var filed access.Request
		if err := json.Unmarshal(w.Body.Bytes(), &filed); err != nil {
			t.Fatal(err)
		}
		return filed
	}
	approve := func(id, email string) int {
		return send(http.MethodPost, "/api/v1/access-requests/"+id+"/decide", map[string]any{"approve": true, "minutes": 1}, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: adminSessionCookie,
				Value: s.seal("admin-session", adminSession{Email: email, Role: roleAdmin, Exp: time.Now().Add(adminSessionTime).Unix()})})
		}).Code
	}

	if s.grantRuleRefusal(in, "HTTP:GET", resource) == "" {
		t.Fatal("allowed with no rule")
	}
	if w := request(child.ID, resource, childKey); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "must ask") {
		t.Fatalf("a child asked for what its parent may not do: %d %s", w.Code, w.Body.String())
	}
	if w := request(in.ID, "/payroll", a.key); w.Code != http.StatusForbidden {
		t.Fatalf("outside the host scopes: %d %s", w.Code, w.Body.String())
	}
	filed := ask(a.key)
	if code := approve(filed.ID, a.agent.OwnerEmail); code != http.StatusForbidden {
		t.Fatalf("self-approval: %d", code)
	}
	if code := approve(filed.ID, "boss@example.test"); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	if reason := s.grantRuleRefusal(in, "HTTP:GET", resource); reason != "" {
		t.Fatalf("approved access refused: %s", reason)
	}
	if reason := s.grantRuleRefusal(child, "HTTP:GET", resource); reason != "" {
		t.Fatalf("the subagent is not covered: %s", reason)
	}
	if s.grantRuleRefusal(in, "HTTP:GET", "/payroll") == "" {
		t.Fatal("access reached another resource")
	}
	if use := s.accessFor(in, "HTTP:GET", resource); use.id != filed.ID || time.Until(use.until) > time.Minute {
		t.Fatalf("grant not tied to the access: %+v", use)
	}

	issued := post("/api/v1/instances/grants", a.key, map[string]any{"instance_id": in.ID, "agent_id": a.agent.AgentID,
		"binary_hash": "hash", "session_id": "run-A", "action": "HTTP:GET", "resource": resource})
	var out struct {
		Grant types.AcquireGrantResponse `json:"grant"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &out); err != nil || issued.Code != http.StatusOK {
		t.Fatalf("grant under access: %d %s", issued.Code, issued.Body.String())
	}
	claims, err := s.minter.Verify(out.Grant.Token)
	held, ok := s.access.Held([]string{in.ID}, "HTTP:GET", resource)
	if err != nil || !ok || claims.Exp > held.Until.Unix() || out.Grant.ExpiresAt.Unix() != claims.Exp {
		t.Fatalf("grant expiry: %v %v %+v", err, ok, claims)
	}
	if w := send(http.MethodPost, "/api/v1/access-requests/"+filed.ID+"/revoke", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer readiness-admin")
	}); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if s.grantRuleRefusal(in, "HTTP:GET", resource) == "" {
		t.Fatal("allowed after revocation")
	}
	if _, err := s.minter.Verify(out.Grant.Token); err == nil {
		t.Fatal("the issued grant survived revocation")
	}

	// An admin's forbid wins over an access approved before it.
	again := ask(a.key)
	if code := approve(again.ID, "boss@example.test"); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	forbid := `forbid(principal, action, resource == Resource::"` + resource + `");`
	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true, Cedar: &forbid}); err != nil {
		t.Fatal(err)
	}
	if s.grantRuleRefusal(in, "HTTP:GET", resource) == "" {
		t.Fatal("an access overrode a forbid")
	}
	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	for _, approval := range s.policyStore.AgentApprovals() {
		if _, err := s.policyStore.DecideAgentApproval(approval.ID, "block", 1, "", false); err != nil {
			t.Fatal(err)
		}
	}
	if w := request(in.ID, resource, a.key); w.Code != http.StatusForbidden {
		t.Fatalf("a blocked role asked: %d %s", w.Code, w.Body.String())
	}
}
