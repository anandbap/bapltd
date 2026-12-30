package api

import (
	"encoding/json"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/syncstate"
	"bap-controlplane/pkg/types"
)

func TestRuleReplayCountsWhoTheRuleWouldAffect(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	// Like the real bundle: a permit and a forbid that look at facts history does not hold.
	current := `permit(principal, action, resource) when { context.executable_class == "build" };
forbid(principal, action, resource) when { context.escapes_workspace == true };
forbid(principal, action, resource) when { context.full_command like "*curl*" };`
	s.policyStore.Update(current, "", false)

	at := func(ago time.Duration) string { return time.Now().UTC().Add(-ago).Format(time.RFC3339Nano) }
	cmd := func(id, session, email, decision, command string, ago time.Duration) audit.Event {
		return audit.Event{EventID: id, SessionID: session, UserEmail: email, ReportingLayer: "broker",
			Executable: "sha256sum", FullCommand: command, Decision: decision, Timestamp: at(ago)}
	}
	hook := cmd("a1-hook", "s1", "", "observed", "sha256sum release.zip", 3*time.Hour-time.Second)
	hook.ReportingLayer, hook.Executable = "hook", "Bash"
	hook.DefenseObservations = []types.DefenseObservation{{Decision: "allow"}}
	_, err := s.auditStore.Ingest([]audit.Event{
		cmd("old", "s1", "a@example.test", "allow", "sha256sum old.zip", 40*24*time.Hour),
		cmd("a1", "s1", "a@example.test", "allow", "sha256sum release.zip", 3*time.Hour),
		hook,
		cmd("a2", "s1", "a@example.test", "allow", "sha256sum release.zip", 2*time.Hour),
		func() audit.Event { // a full Windows path is the same program
			e := cmd("b1", "s2", "b@example.test", "allow", "sha256sum setup.msi", time.Hour)
			e.Executable = `C:\tools\SHA256SUM.EXE`
			return e
		}(),
		cmd("n1", "s3", "", "allow", "sha256sum x.bin", time.Hour),
		cmd("x1", "s2", "b@example.test", "deny", "curl example.invalid", time.Hour),
		{EventID: "p", SessionID: "s1", Executable: "user_prompt", FullCommand: "USER_PROMPT_SUBMITTED", Timestamp: at(time.Hour)},
		{EventID: "adm", SessionID: "s1", Source: "controlplane-admin", Executable: "POLICY_SETTINGS", FullCommand: "sha256sum", Timestamp: at(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.auditSync.Hello("ws-1", syncstate.Manifest{Unsent: 3}, time.Now())

	run := func(draft string) replaySummary {
		body, _ := json.Marshal(map[string]any{"since": "30d", "draft_policy": draft})
		w := adminWorkspaceRequest(s, "POST", "/api/v1/policies/cedar/simulate", string(body), "test-admin")
		if w.Code != 200 {
			t.Fatalf("simulate: %d %s", w.Code, w.Body.String())
		}
		var out struct {
			Replay replaySummary `json:"replay"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Replay
	}

	got := run(current + "\n" + `forbid(principal, action, resource) when { context.executable == "sha256sum" };`)
	if got.CommandsReplayed != 5 || got.NewlyDenied != 4 || got.NewlyAllowed != 0 || got.People != 2 {
		t.Fatalf("counts: %+v", got)
	}
	if len(got.Rows) != 3 || got.Rows[0].Who != "a@example.test" || got.Rows[0].Runs != 2 || got.Rows[0].Change != "denied" {
		t.Fatalf("rows: %+v", got.Rows)
	}
	if len(got.Unreplayable) != 0 || got.PermitsChanged || got.Truncated || got.WorkstationsBehind != 1 {
		t.Fatalf("warnings: %+v", got)
	}

	blind := run(current + "\n" + `forbid(principal, action, resource) when { context.user_email == "a@example.test" };`)
	if len(blind.Unreplayable) != 1 || blind.Unreplayable[0] != "context.user_email" {
		t.Fatalf("unreplayable: %v", blind.Unreplayable)
	}

	lifted := run(`permit(principal, action, resource);`)
	if lifted.NewlyAllowed != 1 || !lifted.PermitsChanged {
		t.Fatalf("lifting the curl rule: %+v", lifted)
	}
}
