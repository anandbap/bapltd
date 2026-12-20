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
	register := func(fingerprint string) (int, string) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", hostToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return call(http.MethodPost, "/api/v1/instances/register", hostToken, map[string]any{"definition": "order-demo",
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof, "fingerprint": fingerprint, "program": "order.py"})
	}
	on, off := true, false
	gate := func(v *bool) {
		if w := setGrantRules(t, s, "admin-secret-test", policy.GrantRules{ApproveAgents: v}); w.Code != http.StatusOK {
			t.Fatalf("settings: %d %s", w.Code, w.Body.String())
		}
	}

	gate(&on)
	gate(nil) // editing rules without naming the gate must not switch it off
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
		map[string]any{"id": pending[0].ID, "decision": "approve", "days": 31}); code != http.StatusBadRequest {
		t.Fatalf("over 30 days: %d %s", code, body)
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
	if _, err := s.policyStore.DecideAgentApproval(pending[0].ID, "block", 0); err != nil {
		t.Fatal(err)
	}
	if reason := s.grantRuleRefusal(inst, "HTTP:GET", "/orders/1"); !strings.Contains(reason, "not approved") {
		t.Fatalf("a blocked agent already running still gets grants: %q", reason)
	}
	gate(&off)
	if code, body := register(""); code != http.StatusOK {
		t.Fatalf("gate off: %d %s", code, body)
	}
}
