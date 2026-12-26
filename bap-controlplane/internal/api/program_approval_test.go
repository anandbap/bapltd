package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

func TestANativeProgramCannotAskAndIsAddedByAnAdmin(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	caller := policy.RoleCaller{Name: "codex", Fingerprint: strings.Repeat("a", 64)}
	_, refused := s.approvalRefusal(caller, "/opt/codex", "program", true)
	if refused == nil || refused.Decision != "not_added" || len(s.policyStore.AgentApprovals()) != 0 {
		t.Fatalf("a program filed a request: %+v", refused)
	}
	add := func(fingerprint string) int {
		body := `{"decision":"add","name":"codex","program":"/opt/codex","create_role":true,"fingerprint":"` + fingerprint + `"}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/agent-approvals", bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer admin-secret-test")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := add("not-a-hash"); code != http.StatusBadRequest {
		t.Fatalf("a bad fingerprint was added: %d", code)
	}
	if code := add(caller.Fingerprint); code != http.StatusOK {
		t.Fatalf("add: %d", code)
	}
	if role, refused := s.approvalRefusal(caller, "/opt/codex", "program", true); role != "codex" {
		t.Fatalf("an added program was refused: %+v", refused)
	}

	// An update changes the hash: refused, and said to be a change.
	updated := policy.RoleCaller{Name: "codex", Fingerprint: strings.Repeat("b", 64)}
	_, refused = s.approvalRefusal(updated, "/opt/codex", "program", true)
	if refused == nil || refused.Decision != "not_added" || !strings.Contains(refused.Error, "it changed") {
		t.Fatalf("a changed program: %+v", refused)
	}
	// A changed script files a new request that points at the earlier approval.
	_, refused = s.approvalRefusal(updated, "/opt/codex", "script", true)
	if refused == nil || refused.Decision != "pending" {
		t.Fatalf("a changed script: %+v", refused)
	}
	for _, a := range s.policyStore.AgentApprovals() {
		if a.ID == refused.RequestID && a.Replaces == "" {
			t.Fatal("the request does not name what it replaces")
		}
	}
}
