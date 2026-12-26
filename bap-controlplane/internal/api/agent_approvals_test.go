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

func TestAProgramGetsAnIdentityOnlyOnceAnAdminApprovesIt(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	hostToken, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	call := func(method, path, bearer string, body any) (int, string) {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	name := "order-demo"
	register := func(fingerprint string) (int, string) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", hostToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return call(http.MethodPost, "/api/v1/instances/register", hostToken, map[string]any{"definition": name,
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof, "fingerprint": fingerprint, "program": "order.py",
			"request_approval": true})
	}
	for _, role := range []string{"order-demo", "report-tool"} {
		if err := s.policyStore.PutAgentRole(policy.AgentRole{Name: role}); err != nil {
			t.Fatal(err)
		}
	}
	for _, fp := range []string{"", "code-v1"} {
		if code, body := register(fp); code != http.StatusForbidden || !strings.Contains(body, "agent approval required") {
			t.Fatalf("unapproved %q: %d %s", fp, code, body)
		}
	}
	pending := s.policyStore.AgentApprovals()
	if len(pending) != 1 || pending[0].Status != "pending" {
		t.Fatalf("pending: %+v", pending)
	}
	decide := map[string]any{"id": pending[0].ID, "decision": "approve"}
	if code, _ := call(http.MethodPost, "/api/v1/admin/agent-approvals", hostToken, decide); code != http.StatusForbidden {
		t.Fatalf("a workstation approved itself: %d", code)
	}
	if code, body := call(http.MethodPost, "/api/v1/admin/agent-approvals", "admin-secret-test",
		map[string]any{"id": pending[0].ID, "decision": "approve", "months": 2}); code != http.StatusBadRequest {
		t.Fatalf("a length that is not offered: %d %s", code, body)
	}
	if code, body := call(http.MethodPost, "/api/v1/admin/agent-approvals", "admin-secret-test", decide); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, body)
	}
	code, body := register("code-v1")
	if code != http.StatusOK {
		t.Fatalf("approved: %d %s", code, body)
	}
	if code, body := register("code-v2"); code != http.StatusForbidden {
		t.Fatalf("changed code kept the approval: %d %s", code, body)
	}

	var out struct {
		ID string `json:"instance_id"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	inst, ok := s.instances.Get(out.ID)
	if !ok {
		t.Fatal("instance not found")
	}
	// A program that names itself nothing gets the admin's name.
	name = ""
	if code, body := register("code-v1"); code != http.StatusOK || !strings.Contains(body, `"definition":"order-demo"`) {
		t.Fatalf("no name stated: %d %s", code, body)
	}
	if code, body := register("tool-v1"); code != http.StatusForbidden {
		t.Fatalf("unapproved, no name: %d %s", code, body)
	}
	var blank string
	for _, a := range s.policyStore.AgentApprovals() {
		if a.Fingerprint == "tool-v1" {
			blank = a.ID
		}
	}
	if _, err := s.policyStore.DecideAgentApproval(blank, "approve", 0, "", false); err == nil {
		t.Fatal("approved with no name at all")
	}
	if code, body := call(http.MethodPost, "/api/v1/admin/agent-approvals", "admin-secret-test",
		map[string]any{"id": blank, "decision": "approve", "name": "Report Tool"}); code != http.StatusOK {
		t.Fatalf("approve with a name: %d %s", code, body)
	}
	if code, body := register("tool-v1"); code != http.StatusOK || !strings.Contains(body, `"definition":"report-tool"`) {
		t.Fatalf("assigned name: %d %s", code, body)
	}
	name = "something-else"
	if code, body := register("tool-v1"); code != http.StatusForbidden {
		t.Fatalf("a self-chosen name was accepted: %d %s", code, body)
	}
	name = "order-demo"
	if _, err := s.policyStore.DecideAgentApproval(pending[0].ID, "block", 0, "", false); err != nil {
		t.Fatal(err)
	}
	if reason := s.grantRuleRefusal(inst, "HTTP:GET", "/orders/1"); !strings.Contains(reason, "not approved") {
		t.Fatalf("a blocked agent already running still gets grants: %q", reason)
	}
	// There is no switch: asking to turn approval off changes nothing.
	call(http.MethodPost, "/api/v1/admin/policy/settings", "admin-secret-test",
		map[string]any{"grant_rules": map[string]any{"approve_agents": false, "rules": []any{}}})
	for _, fp := range []string{"", "code-v9"} {
		if code, body := register(fp); code != http.StatusForbidden {
			t.Fatalf("approval was switched off for %q: %d %s", fp, code, body)
		}
	}
}

func TestRefusedShellIsToldTheOnlyAllowedForm(t *testing.T) {
	_, refused := setupTestServer().approvalRefusal(policy.RoleCaller{Name: "tester"}, "", false)
	if refused == nil || refused.Decision != "" || !strings.Contains(refused.Error, "only PowerShell with a script file is allowed: powershell -File") {
		t.Fatalf("%+v", refused)
	}
}
