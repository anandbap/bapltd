package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/hitl"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

func escalationBody(task, sessionID string) types.StepUpEscalationRequest {
	return types.StepUpEscalationRequest{
		TaskID: task, SessionID: sessionID, AgentID: "claimed-agent",
		Resource: "repo/report", Action: "fs:write", Reason: "Update the report",
	}
}

func TestEscalationRoutesRequireACredential(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	made, err := s.escalationMgr.RequestEscalation("task", "", "agent", "repo/report", "fs:write", "reason")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.escalationMgr.ResolveEscalation(made.EscalationID, "approve", "reviewer@example.test", time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "forged"} {
		headers := map[string]string{}
		if token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		if w := call(s, http.MethodPost, "/api/v1/escalation/request", escalationBody("other", ""), headers); w.Code != 401 {
			t.Errorf("create with %q: %d %s", token, w.Code, w.Body.String())
		}
		w := call(s, http.MethodGet, "/api/v1/escalation/"+made.EscalationID, nil, headers)
		if w.Code != 401 || strings.Contains(w.Body.String(), "task-grant-") {
			t.Errorf("read with %q: %d %s", token, w.Code, w.Body.String())
		}
	}
	if got := len(s.escalationMgr.ListEscalations()); got != 1 {
		t.Fatalf("refused callers created requests: %d", got)
	}
	if w := settingsCall(s, http.MethodGet, "/api/v1/escalation/"+made.EscalationID, nil, true); w.Code != 200 {
		t.Errorf("administrator read: %d %s", w.Code, w.Body.String())
	}
}

func TestEscalationBelongsToTheRequestingWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	mine, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	theirs, _ := enroll(t, s, "other-app", "workstation-b", "asset-b")
	as := func(token string) map[string]string { return map[string]string{"Authorization": "Bearer " + token} }

	w := call(s, http.MethodPost, "/api/v1/escalation/request", escalationBody("task", ""), as(mine))
	var made hitl.EscalationRequest
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil || w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(mine)
	if err != nil {
		t.Fatal(err)
	}
	if made.Requester.InstanceID != "workstation-a" || made.AgentID != claims.AgentID || made.AgentID == "claimed-agent" {
		t.Fatalf("requester came from the body: %+v", made)
	}

	// The same task from another workstation is not throttled by this one.
	if w := call(s, http.MethodPost, "/api/v1/escalation/request", escalationBody("task", ""), as(theirs)); w.Code != 201 {
		t.Errorf("second workstation: %d %s", w.Code, w.Body.String())
	}

	if _, err := s.escalationMgr.ResolveEscalation(made.EscalationID, "approve", "reviewer@example.test", time.Minute); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/escalation/" + made.EscalationID
	if w := call(s, http.MethodGet, path, nil, as(theirs)); w.Code != 404 || strings.Contains(w.Body.String(), "task-grant-") {
		t.Errorf("another workstation read: %d %s", w.Code, w.Body.String())
	}
	if w := call(s, http.MethodGet, path, nil, as(mine)); w.Code != 200 || !strings.Contains(w.Body.String(), "task-grant-") {
		t.Errorf("requester read: %d %s", w.Code, w.Body.String())
	}

	// A request the administrator made is not readable by a workstation.
	admin, err := s.escalationMgr.RequestEscalation("admin-task", "", "agent", "repo/report", "fs:write", "reason")
	if err != nil {
		t.Fatal(err)
	}
	if w := call(s, http.MethodGet, "/api/v1/escalation/"+admin.EscalationID, nil, as(mine)); w.Code != 404 {
		t.Errorf("administrator's request read: %d %s", w.Code, w.Body.String())
	}
}

func TestEscalationSessionMustBelongToTheWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	headers := map[string]string{"Authorization": "Bearer " + token}
	for id, instance := range map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b"} {
		if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: id, AppID: "claude-code", InstanceID: instance}); err != nil {
			t.Fatal(err)
		}
	}
	for i, tc := range []struct {
		session string
		want    int
	}{{"sess-theirs", 403}, {"sess-unknown", 403}, {"sess-mine", 201}} {
		body := escalationBody("task-"+string(rune('a'+i)), tc.session)
		if w := call(s, http.MethodPost, "/api/v1/escalation/request", body, headers); w.Code != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.session, w.Code, tc.want, w.Body.String())
		}
	}
}

func TestEscalationRecordsTheCredentialThatDecided(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	made, err := s.escalationMgr.RequestEscalation("task", "", "agent", "repo/report", "fs:write", "reason")
	if err != nil {
		t.Fatal(err)
	}
	body := types.StepUpResolveRequest{EscalationID: made.EscalationID, Decision: "approve", ReviewerEmail: "typed@example.test", TTLSeconds: 60}
	w := settingsCall(s, http.MethodPost, "/api/v1/escalation/resolve", body, true)
	var resolved hitl.EscalationRequest
	if err := json.Unmarshal(w.Body.Bytes(), &resolved); err != nil || w.Code != 200 {
		t.Fatalf("resolve: %d %s", w.Code, w.Body.String())
	}
	if resolved.ResolvedWith != resolvedWithAdminToken || resolved.ReviewerEmail != "typed@example.test" {
		t.Fatalf("decision record: %+v", resolved)
	}
}
