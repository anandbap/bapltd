package authz

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// coachFixture is a workspace with one script, and the checks BAP derives for running it.
type coachFixture struct {
	zsp, ws, command string
	checks           []ZSPActionCheck
}

func newCoachFixture(t *testing.T) coachFixture {
	t.Helper()
	f := coachFixture{zsp: t.TempDir(), ws: t.TempDir(), command: "python check.py"}
	f.write(t, "check.py", "print('ok')\n")
	f.checks = ResolveZSPCommandChecks(f.command, "python", "check.py", "", "", f.ws, "bash")
	return f
}

func (f coachFixture) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.ws, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f coachFixture) run(session, command string) (string, error) {
	_, grant, _, err := AuthorizeSessionCommandBatch(f.zsp, session, "claude-code", command, f.ws, f.checks, true, nil, "bash")
	if err != nil || grant == nil {
		return "", err
	}
	return grant.RuleID, nil
}

// ask raises the request the broker would raise for command.
func (f coachFixture) ask(t *testing.T, session, command string) PendingApproval {
	t.Helper()
	_, _, _, secret, err := EnsureSessionPrincipal(f.zsp, session, "claude-code")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPermissionPolicy(f.zsp, secret)
	if err != nil {
		t.Fatal(err)
	}
	actions, resources, _ := EvaluateApprovalScope(policy, f.checks, f.ws, session)
	p, err := RaisePendingApproval(f.zsp, PendingApproval{SessionID: session, RequestingSessionID: session, ClientType: "claude-code",
		Mission: "TASK_EXECUTION", Goal: command, Command: command, Workspace: f.ws, Shell: "bash", Actions: actions, Resources: resources, MaxUses: 1, TTLSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

// The whole loop: asked, approved and remembered, then permitted without asking until something changes.
func TestApprovalCoachEndToEnd(t *testing.T) {
	f := newCoachFixture(t)
	if _, err := f.run("s1", f.command); err == nil {
		t.Fatal("running an interpreter must need approval before anything is remembered")
	}

	req := f.ask(t, "s1", f.command)
	approved, _, err := DecidePendingApproval(f.zsp, req.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := RememberApproved(f.zsp, *approved, 0, "developer")
	if err != nil {
		t.Fatal(err)
	}
	if len(rule.Files) != 1 || rule.ExpiresAt.Sub(rule.CreatedAt) != DefaultRememberTTL {
		t.Fatalf("rule must pin the script and last the default: %+v", rule)
	}
	if yes, no := ApprovalHistory(f.zsp, f.command, f.ws); yes != 1 || no != 0 {
		t.Fatalf("history = %d approved, %d denied", yes, no)
	}

	// A new session, with no approval of its own, is permitted by the rule, each time.
	for _, session := range []string{"s2", "s2", "s3"} {
		if id, err := f.run(session, f.command); err != nil || id != rule.ID {
			t.Fatalf("%s: rule %q, err %v", session, id, err)
		}
	}
	// Different arguments are a different question.
	if _, err := f.run("s4", f.command+" --fix"); err == nil {
		t.Fatal("another command must not use the rule")
	}
	// So is the same command in another folder.
	other := f
	other.ws = t.TempDir()
	other.write(t, "check.py", "print('ok')\n")
	if _, err := other.run("s5", f.command); err == nil {
		t.Fatal("the rule must stay in its workspace")
	}
	// So is the same text under another shell, which may resolve it differently.
	if MatchRememberedRule(f.zsp, f.command, f.ws, "cmd") != nil {
		t.Fatal("a rule approved under bash must not apply to cmd")
	}
	// And a workspace file that could run instead of the program.
	f.write(t, "python.cmd", "@echo planted\n")
	if _, err := f.run("s5b", f.command); err == nil {
		t.Fatal("a planted python.cmd must stop the rule")
	}
	if err := os.Remove(filepath.Join(f.ws, "python.cmd")); err != nil {
		t.Fatal(err)
	}
	// An edited script is asked about again, and the original content restores the rule.
	f.write(t, "check.py", "print('changed')\n")
	if _, err := f.run("s6", f.command); err == nil {
		t.Fatal("a changed script must not use the rule")
	}
	f.write(t, "check.py", "print('ok')\n")
	if _, err := f.run("s7", f.command); err != nil {
		t.Fatal(err)
	}
	// Forgetting it puts the question back.
	if err := ForgetRememberedRule(f.zsp, rule.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run("s8", f.command); err == nil {
		t.Fatal("a forgotten rule must not permit")
	}
}

func TestApprovalCoachIgnoresTamperedAndExpiredRules(t *testing.T) {
	f := newCoachFixture(t)
	req := f.ask(t, "s1", f.command)
	req.Status = "approved"
	rule, err := RememberApproved(f.zsp, req, time.Hour, "developer")
	if err != nil {
		t.Fatal(err)
	}
	path := rulePath(f.zsp, rule.ID)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(original), "python check.py", "python other.py", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if MatchRememberedRule(f.zsp, "python other.py", f.ws, "bash") != nil {
		t.Fatal("an edited rule file must be ignored")
	}

	secret, err := loadOrCreatePEPSecret(f.zsp)
	if err != nil {
		t.Fatal(err)
	}
	expired := *rule
	expired.CreatedAt, expired.ExpiresAt = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	expired.Signature = ruleSignature(secret, expired)
	data, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if MatchRememberedRule(f.zsp, f.command, f.ws, "bash") != nil {
		t.Fatal("an expired rule must not match")
	}
}

func TestApprovalCoachAsksAboutEachCommandSeparately(t *testing.T) {
	f := newCoachFixture(t)
	first := f.ask(t, "s1", f.command)
	if again := f.ask(t, "s1", f.command); again.ID != first.ID {
		t.Fatalf("a retry must reuse the request: %s and %s", first.ID, again.ID)
	}
	if other := f.ask(t, "s1", f.command+" --fix"); other.ID == first.ID {
		t.Fatal("another command must not hide behind the first request")
	}
}

func TestApprovalCoachRefusesWhatMustAlwaysBeAsked(t *testing.T) {
	f := newCoachFixture(t)
	base := PendingApproval{ID: "req-x", SessionID: "s1", ClientType: "claude-code", Status: "approved", Workspace: f.ws,
		Resources: []string{"workspace://current"}}
	for _, c := range []struct{ command, action string }{
		{"git push origin main", "git:push:write"},
		{"python check.py && git push", "dev:python:exec"},
		{"python $SCRIPT", "dev:python:exec"},
		{"python check.py", "policy:edit"},
		{"", "dev:python:exec"},
	} {
		p := base
		p.Command, p.Actions = c.command, []string{c.action}
		if _, err := RememberApproved(f.zsp, p, 0, "developer"); !errors.Is(err, ErrNotRememberable) {
			t.Errorf("%q (%s) must not be remembered, got %v", c.command, c.action, err)
		}
	}
	pending := base
	pending.Status, pending.Command, pending.Actions = "pending", f.command, []string{"dev:python:exec"}
	if _, err := RememberApproved(f.zsp, pending, 0, "developer"); !errors.Is(err, ErrNotRememberable) {
		t.Errorf("an unapproved request must not become a rule, got %v", err)
	}
	// Naming the delegation type without a matching rule authorizes nothing.
	_, _, err := SubmitTaskEnvelopeWithDelegation(f.zsp, "s1", "claude-code", "TASK_EXECUTION", "run", f.command,
		[]string{"dev:python:exec"}, []string{"workspace://current"}, "", DelegationRememberedRule, 1, time.Minute)
	if !errors.Is(err, ErrHighRiskApprovalRequired) {
		t.Errorf("delegation type alone must not mint, got %v", err)
	}
}
