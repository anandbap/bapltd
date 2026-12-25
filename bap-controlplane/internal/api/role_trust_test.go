package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
)

func TestARoleExistsBeforeItCanBeAskedForAndSaysWhoMayAssumeIt(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	host, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	on := true
	if w := setGrantRules(t, s, "admin-secret-test", policy.GrantRules{ApproveAgents: &on}); w.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	call := func(path, bearer string, body any) (int, string) {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	role := func(body map[string]any) int {
		code, _ := call("/api/v1/admin/agent-roles", "admin-secret-test", body)
		return code
	}
	prove := func(key ed25519.PrivateKey) string {
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	var reply string
	register := func(name, parent string, parentKey ed25519.PrivateKey) (int, string, ed25519.PrivateKey) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		body := map[string]any{"definition": name, "fingerprint": "v1", "program": name, "request_approval": true,
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": prove(key)}
		if parent != "" {
			body["parent_instance"], body["parent_proof"] = parent, prove(parentKey)
		}
		var code int
		code, reply = call("/api/v1/instances/register", host, body)
		var out struct {
			ID string `json:"instance_id"`
		}
		_ = json.Unmarshal([]byte(reply), &out)
		return code, out.ID, key
	}
	decide := func(name, decision string) {
		for _, a := range s.policyStore.AgentApprovals() {
			if a.Name == name {
				if code, body := call("/api/v1/admin/agent-approvals", "admin-secret-test", map[string]any{"id": a.ID, "decision": decision}); code != http.StatusOK {
					t.Fatalf("%s %s: %d %s", decision, name, code, body)
				}
				return
			}
		}
		t.Fatalf("no request for %s", name)
	}

	if code, _, _ := register("planner", "", nil); code != http.StatusForbidden || !strings.Contains(reply, "agent approval required") || len(s.policyStore.AgentApprovals()) != 1 {
		t.Fatalf("a program with no role could not ask: %d %s", code, reply)
	}
	if code, _ := call("/api/v1/admin/agent-roles", host, map[string]any{"name": "planner"}); code != http.StatusForbidden {
		t.Fatalf("a workstation made itself a role: %d", code)
	}
	if role(map[string]any{"name": "planner", "parent_role": "///"}) != http.StatusBadRequest || role(map[string]any{"name": "planner", "parent_role": "planner"}) != http.StatusBadRequest {
		t.Fatal("an unusable parent_role was accepted")
	}
	role(map[string]any{"name": "planner", "workstations": []string{"another-machine"}})
	if code, _, _ := register("planner", "", nil); code != http.StatusForbidden {
		t.Fatalf("a workstation the role does not name was admitted: %d", code)
	}
	role(map[string]any{"name": "planner"})
	role(map[string]any{"name": "other"})
	role(map[string]any{"name": "builder", "parent_role": "planner"})
	register("planner", "", nil)
	register("other", "", nil)
	decide("planner", "approve")
	decide("other", "approve")
	_, planner, plannerKey := register("planner", "", nil)
	_, other, otherKey := register("other", "", nil)

	if code, _, _ := register("builder", other, otherKey); code != http.StatusForbidden || !strings.Contains(reply, "agent approval required") {
		t.Fatalf("builder under the wrong parent: %d %s", code, reply)
	}
	register("builder", planner, plannerKey)
	decide("builder", "approve")
	if code, _, _ := register("builder", other, otherKey); code != http.StatusForbidden {
		t.Fatalf("an approval let builder run under the wrong parent: %d", code)
	}
	code, childID, _ := register("builder", planner, plannerKey)
	if code != http.StatusOK {
		t.Fatalf("builder under planner: %d %s", code, reply)
	}
	child, ok := s.instances.Get(childID)
	if !ok || s.grantRuleRefusal(child, "HTTP:GET", "/x") != "" {
		t.Fatal("a trusted subagent was refused a grant")
	}
	// A block on the parent stops the child, and stops the parent starting another.
	decide("planner", "block")
	if s.grantRuleRefusal(child, "HTTP:GET", "/x") == "" {
		t.Fatal("the subagent of a blocked parent still gets grants")
	}
	if code, _, _ := register("builder", planner, plannerKey); code != http.StatusForbidden {
		t.Fatalf("a blocked parent started a subagent: %d", code)
	}
	decide("planner", "approve")
	// Changing the role reaches agents already running.
	role(map[string]any{"name": "builder", "parent_role": "planner", "workstations": []string{"another-machine"}})
	if s.grantRuleRefusal(child, "HTTP:GET", "/x") == "" {
		t.Fatal("a narrowed role still trusts a running agent")
	}
	// Deleting a role takes its approvals with it.
	if role(map[string]any{"name": "builder", "delete": true}) != http.StatusOK {
		t.Fatal("delete")
	}
	role(map[string]any{"name": "builder", "parent_role": "planner"})
	if code, _, _ := register("builder", planner, plannerKey); code != http.StatusForbidden {
		t.Fatalf("a recreated role kept an old approval: %d", code)
	}
}
