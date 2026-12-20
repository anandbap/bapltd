package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
)

func TestSubagentRolesAndConditionsOverTheAPI(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	host, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	on := true
	if w := setGrantRules(t, s, "admin-secret-test", policy.GrantRules{ApproveAgents: &on}); w.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	call := func(path, bearer string, body any) (int, []byte) {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.Bytes()
	}
	prove := func(key ed25519.PrivateKey) string {
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	register := func(name, parent string, parentKey ed25519.PrivateKey) (int, string, ed25519.PrivateKey) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		body := map[string]any{"definition": name, "fingerprint": name + "-v1", "program": name,
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": prove(key)}
		if parent != "" {
			body["parent_instance"], body["parent_proof"] = parent, prove(parentKey)
		}
		code, raw := call("/api/v1/instances/register", host, body)
		var out struct {
			ID string `json:"instance_id"`
		}
		_ = json.Unmarshal(raw, &out)
		return code, out.ID, key
	}
	entry := func(name string) policy.AgentApproval {
		for _, a := range s.policyStore.AgentApprovals() {
			if a.Name == name {
				return a
			}
		}
		t.Fatalf("no entry for %s", name)
		return policy.AgentApproval{}
	}
	decide := func(name, decision string, extra map[string]any) int {
		body := map[string]any{"id": entry(name).ID, "decision": decision}
		for k, v := range extra {
			body[k] = v
		}
		code, _ := call("/api/v1/admin/agent-approvals", "admin-secret-test", body)
		return code
	}

	for _, name := range []string{"planner", "other", "builder"} {
		register(name, "", nil)
	}
	decide("planner", "approve", nil)
	decide("other", "approve", nil)
	if code := decide("builder", "approve", map[string]any{"parent_role": "planner", "only_host": "elsewhere"}); code != http.StatusOK {
		t.Fatalf("approve with conditions: %d", code)
	}
	decide("builder", "approve", nil)
	if a := entry("builder"); a.ParentRole != "planner" || a.OnlyHost != "elsewhere" {
		t.Fatalf("conditions left out were not kept: %+v", a)
	}
	decide("builder", "approve", map[string]any{"only_host": ""})
	if a := entry("builder"); a.ParentRole != "planner" || a.OnlyHost != "" {
		t.Fatalf("an empty only_host should remove only that: %+v", a)
	}
	if code := decide("builder", "approve", map[string]any{"parent_role": "///"}); code != http.StatusBadRequest {
		t.Fatalf("an unusable parent_role: %d", code)
	}

	_, planner, plannerKey := register("planner", "", nil)
	_, other, otherKey := register("other", "", nil)
	if code, _, _ := register("builder", other, otherKey); code != http.StatusForbidden {
		t.Fatalf("builder under the wrong parent: %d", code)
	}
	code, childID, _ := register("builder", planner, plannerKey)
	if code != http.StatusOK {
		t.Fatalf("builder under planner: %d", code)
	}
	child, ok := s.instances.Get(childID)
	if !ok || s.grantRuleRefusal(child, "HTTP:GET", "/x") != "" {
		t.Fatal("a trusted subagent was refused a grant")
	}
	decide("planner", "block", nil)
	if s.grantRuleRefusal(child, "HTTP:GET", "/x") == "" {
		t.Fatal("the subagent of a blocked parent still gets grants")
	}
	// The builder entry with no parent condition must not let a blocked parent start subagents.
	decide("builder", "approve", map[string]any{"parent_role": ""})
	if code, _, _ := register("builder", planner, plannerKey); code != http.StatusForbidden {
		t.Fatalf("a blocked parent started a subagent: %d", code)
	}
}

func TestARoleIsAssumedOnlyByWhatItTrusts(t *testing.T) {
	s := setupTestServer()
	ask := func(c policy.RoleCaller) policy.AgentApproval {
		a, err := s.policyStore.RequestAgentApproval(c, "tool.exe")
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	decide := func(id, decision string, trust ...policy.RoleTrust) {
		if _, err := s.policyStore.DecideAgentApproval(id, decision, 0, "", trust...); err != nil {
			t.Fatal(err)
		}
	}
	assume := func(c policy.RoleCaller) string {
		role, _ := s.policyStore.AssumableRole(c)
		return role
	}
	on, under := "wkstn-1", "planner"
	here := policy.RoleCaller{Name: "builder", Fingerprint: "v1", Host: on, ParentRole: under}
	elsewhere, alone := here, here
	elsewhere.Host, alone.ParentRole = "wkstn-2", ""

	first := ask(here)
	decide(first.ID, "approve", policy.RoleTrust{OnlyHost: &on, ParentRole: &under})
	if assume(here) != "builder" || assume(elsewhere) != "" || assume(alone) != "" {
		t.Fatalf("conditions not applied: %q %q %q", assume(here), assume(elsewhere), assume(alone))
	}
	// Another machine asks separately; the role can then trust both.
	second := ask(elsewhere)
	if second.ID == first.ID || second.Status != "pending" {
		t.Fatalf("a caller the entry does not trust was answered by it: %+v", second)
	}
	decide(second.ID, "approve")
	if assume(elsewhere) != "builder" || assume(alone) != "builder" {
		t.Fatal("an entry with no conditions should trust any caller with the code")
	}
	// Renewing without naming conditions keeps them.
	decide(first.ID, "approve")
	for _, a := range s.policyStore.AgentApprovals() {
		if a.ID == first.ID && (a.OnlyHost != on || a.ParentRole != under) {
			t.Fatalf("renewal dropped the conditions: %+v", a)
		}
	}
	// A block wins over any approval of the same role.
	decide(first.ID, "block")
	if assume(here) != "" || assume(elsewhere) != "builder" {
		t.Fatalf("block not applied where it trusts: %q %q", assume(here), assume(elsewhere))
	}
	if again := ask(here); again.ID != first.ID || again.Status != "blocked" {
		t.Fatalf("a blocked caller got a new request: %+v", again)
	}
	// With no name stated, two roles trusting the same code are not chosen between.
	other := ask(policy.RoleCaller{Name: "reviewer", Fingerprint: "v1", Host: "wkstn-2"})
	decide(other.ID, "approve")
	nameless := policy.RoleCaller{Fingerprint: "v1", Host: "wkstn-2"}
	if got := assume(nameless); got != "" {
		t.Fatalf("picked %q from two roles", got)
	}
}
