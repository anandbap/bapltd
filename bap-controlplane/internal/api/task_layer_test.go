package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/intent"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

func attestTask(t *testing.T, s *Server, taskID, sessionID, source string, actions ...string) {
	t.Helper()
	if _, err := s.intentMgr.AttestIntent(taskID, sessionID, "a@corp.test", "goal", []string{"*"}, actions, time.Minute, source); err != nil {
		t.Fatal(err)
	}
}

func TestGrantRefusedWithoutTaskWhenRequired(t *testing.T) {
	t.Setenv("BAP_REQUIRE_TASK", "true")
	s := setupTestServer()
	q := permissionQuery{skipKillSwitch: true, skipRoleTrust: true, skipRules: true, skipScopes: true,
		checkTask: true, sessionID: "sess-task", action: "GET", env: "dev"}

	if layer, _ := s.permissionRefusal(q); layer != layerTask {
		t.Fatalf("no task: layer %q", layer)
	}
	attestTask(t, s, "own", "sess-task", intent.SourceWorkstation, "GET")
	if layer, _ := s.permissionRefusal(q); layer != layerTask {
		t.Fatalf("a task the agent declared for itself: layer %q", layer)
	}
	attestTask(t, s, "ticket", "sess-task", intent.SourceOperator, "GET")
	if layer, reason := s.permissionRefusal(q); layer != "" {
		t.Fatalf("an operator's task: %s %s", layer, reason)
	}
}

// taskGrant asks for a grant in a session whose operator task declares the action.
func taskGrant(t *testing.T, action string) (*Server, types.AcquireGrantResponse, int, string) {
	t.Helper()
	s, agent, _ := oauthFixture(t) // registered for HTTP:GET on /orders/*
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-task", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	attestTask(t, s, "task-42", "sess-task", intent.SourceOperator, action)
	resp, status, msg := s.issueGrant(httptest.NewRequest("POST", "/", nil), agent,
		types.AcquireGrantRequest{SessionID: "sess-task", Action: action, Resource: "/orders/1", BinaryHash: "hash"}, authz.NotAfter(time.Time{}))
	return s, resp, status, msg
}

func TestTaskNeverAddsPermission(t *testing.T) {
	_, _, status, msg := taskGrant(t, "HTTP:DELETE")
	if !strings.Contains(msg, "outside the permitted scopes") {
		t.Fatalf("a task naming the action must not widen the scopes: %d %q", status, msg)
	}
}

func TestTaskIDInGrantAndAudit(t *testing.T) {
	s, resp, status, msg := taskGrant(t, "HTTP:GET")
	if msg != "" {
		t.Fatalf("issue: %d %s", status, msg)
	}
	claims, err := s.minter.Verify(resp.Token)
	if err != nil || claims.TaskID != "task-42" {
		t.Fatalf("the grant does not name the task: %v %+v", err, claims)
	}
	for _, ev := range s.auditStore.List(0) {
		if ev.Executable == "task_grant" && ev.GrantID == resp.GrantID {
			return
		}
	}
	t.Fatal("the log does not name the task")
}
