package api

// Access is tied to a declared task (backlog B18). A task can only reduce access: this is one more
// layer that may refuse, and it never allows what another layer refuses.
//
// With BAP_REQUIRE_TASK=true an agent gets a grant only under a task that someone other than the
// agent's workstation declared, with the administrator's credential.

import (
	"os"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/intent"
	"bap-controlplane/internal/setup"
)

const layerTask = "task"

// taskRequired is the console's switch, or else BAP_REQUIRE_TASK. A switch that cannot be read is on.
func (s *Server) taskRequired() bool {
	if section, ok := s.setup.Get(setup.Tasks); ok {
		set, err := parseTasks(section.Data)
		return err != nil || set.Required
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("BAP_REQUIRE_TASK")), "true")
}

// taskRefusal returns why the session's declared task refuses the action, or the ID of the task it
// is allowed under ("" when the session has none and none is required).
func (s *Server) taskRefusal(sessionID, action, env string) (taskID, reason string) {
	var tasks []intent.IntentAttestation
	if sessionID != "" {
		tasks = s.intentMgr.ForSession(sessionID)
	}
	required := s.taskRequired()
	if len(tasks) == 0 {
		if required {
			return "", "a declared task is required, and this session has none"
		}
		return "", ""
	}
	if env == "" {
		env = "unspecified" // only a task for every environment covers it
	}
	operator := ""
	for _, task := range tasks {
		if !time.Now().Before(task.ExpiresAt) {
			continue
		}
		if ok, _, err := s.intentMgr.VerifyActionAgainstIntent(task.TaskID, action, env); !ok {
			return "", err.Error()
		}
		if taskID == "" {
			taskID = task.TaskID
		}
		if task.Source == intent.SourceOperator {
			operator = task.TaskID
		}
	}
	switch {
	case taskID == "":
		return "", "the session's declared task has expired"
	case operator != "":
		return operator, ""
	case required:
		return "", "a task declared by an operator is required; the agent's own declaration is not enough"
	}
	return taskID, ""
}

// auditTaskGrant logs which task a grant was issued under.
func (s *Server) auditTaskGrant(taskID, grantID, sessionID string) {
	if s.auditStore == nil || taskID == "" {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID: "task-" + randomURLToken(12), Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source: "intent_governance", Executable: "task_grant", SessionID: sessionID, GrantID: grantID,
		FullCommand: "grant " + grantID + " issued under task " + taskID, Decision: "ALLOW",
	}})
}
