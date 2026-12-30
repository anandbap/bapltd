package authz

import (
	"testing"
	"time"

	"bap-edge/internal/passkey"
)

func historyRequest(signed time.Time) passkey.Request {
	return passkey.Request{Version: 1, RequestID: "req-1", User: "dev@example.test", Agent: "test", Project: "/work/app",
		Session: "s1", Scope: "once", Actions: []string{"dev:custom:deploy"}, Resources: []string{"workspace://current"},
		Command: "deploy staging", CreatedAt: signed.UTC().Format(time.RFC3339), ExpiresAt: signed.Add(time.Minute).UTC().Format(time.RFC3339)}
}

func TestHistoryMatchesOnlyTheExactRecentUneditedRequest(t *testing.T) {
	a := usePasskeyMode(t)
	dir, now := t.TempDir(), time.Now()
	want := historyRequest(now.Add(-time.Hour))
	if err := SaveHistory(dir, a.approve(t, want)); err != nil {
		t.Fatal(err)
	}
	keys := []passkey.Key{a.key}
	if _, ok := FindHistory(dir, want, keys, now); !ok {
		t.Fatal("the exact request missed")
	}
	other := map[string]func(*passkey.Request){
		"project":   func(r *passkey.Request) { r.Project = "/work/other" },
		"agent":     func(r *passkey.Request) { r.Agent = "other" },
		"arguments": func(r *passkey.Request) { r.Command = "deploy production" },
		"effects":   func(r *passkey.Request) { r.Actions = []string{"dev:custom:deploy", "git:push"} },
	}
	for name, change := range other {
		r := want
		change(&r)
		if _, ok := FindHistory(dir, r, keys, now); ok {
			t.Errorf("another %s matched", name)
		}
	}
	if _, ok := FindHistory(dir, want, keys, now.Add(31*24*time.Hour)); ok {
		t.Error("older than 30 days matched")
	}
	if _, ok := FindHistory(dir, want, nil, now); ok {
		t.Error("a revoked passkey matched")
	}
	edited := a.approve(t, want)
	edited.Request.Command = "deploy production"
	if err := SaveHistory(dir, edited); err != nil {
		t.Fatal(err)
	}
	if _, ok := FindHistory(dir, edited.Request, keys, now); ok {
		t.Error("an edited record matched")
	}
}

func TestHistoryIneligible(t *testing.T) {
	p := PendingApproval{Command: "deploy staging", Workspace: "/work/app", Actions: []string{"dev:custom:deploy"}}
	if !HistoryEligible(PolicyEvaluation{}, p) {
		t.Fatal("an ordinary request is eligible")
	}
	for name, ev := range map[string]PolicyEvaluation{
		"no_auto_approve": {NeedsApproval: []PairDecision{{NoAutoApprove: true}}},
		"unknown program": {NeedsApproval: []PairDecision{{RuleID: unknownProgramRule}}},
		"denied":          {Denied: []PairDecision{{}}},
	} {
		if HistoryEligible(ev, p) {
			t.Errorf("%s is eligible", name)
		}
	}
	for _, action := range []string{SensitiveWriteAction, "policy:write", "grant:create", "admin:user"} {
		q := p
		q.Actions = []string{action}
		if HistoryEligible(PolicyEvaluation{}, q) {
			t.Errorf("%s is eligible", action)
		}
	}
	// A session or remembered approval is never kept.
	a := usePasskeyMode(t)
	dir := t.TempDir()
	for _, scope := range []string{"session", "remember"} {
		r := historyRequest(time.Now())
		r.Scope = scope
		if err := SaveHistory(dir, a.approve(t, r)); err != nil {
			t.Fatal(err)
		}
		if _, ok := FindHistory(dir, r, []passkey.Key{a.key}, time.Now()); ok {
			t.Errorf("scope %s was kept", scope)
		}
	}
}

// approved raises the request, approves it with a passkey and returns the project.
func approved(t *testing.T, a testApprover, dir string) string {
	t.Helper()
	project := t.TempDir()
	p := raiseDeploy(t, dir, "s1", project)
	r := historyRequest(time.Now())
	r.RequestID, r.Project, r.ExpiresAt = p.ID, project, time.Now().Add(10*time.Minute).UTC().Format(time.RFC3339)
	if _, _, err := DecidePendingApprovalWithRecord(dir, p.ID, a.approve(t, r), "dev@example.test"); err != nil {
		t.Fatal(err)
	}
	return project
}

func raiseDeploy(t *testing.T, dir, session, project string) *PendingApproval {
	t.Helper()
	p, err := RaisePendingApproval(dir, PendingApproval{SessionID: session, ClientType: "test", Actions: []string{"dev:custom:deploy"},
		Resources: []string{"workspace://current"}, Command: "deploy staging", Workspace: project, MaxUses: 1, TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func setOffline(t *testing.T, down bool) {
	previous := Offline
	t.Cleanup(func() { Offline = previous })
	Offline = func() bool { return down }
}

func TestExactMatchAllowsOneUseOnlyOffline(t *testing.T) {
	a := usePasskeyMode(t)
	dir := t.TempDir()
	setOffline(t, false)
	project := approved(t, a, dir)
	if p := raiseDeploy(t, dir, "s2", project); p.Status != "pending" {
		t.Fatalf("online used history: %s", p.Status)
	}
	setOffline(t, true)
	if p := raiseDeploy(t, dir, "s3", project); p.Status != "approved" {
		t.Fatalf("offline ignored history: %s", p.Status)
	}
	checks := []ZSPActionCheck{{Action: "dev:custom:deploy", CanonicalResource: "workspace://current"}}
	use := func() error {
		_, _, _, err := VerifyOrConsumeSessionZSPChecks(dir, "s3", "test", checks, "deploy staging", project, true, nil)
		return err
	}
	if err := use(); err != nil {
		t.Fatalf("refused: %v", err)
	}
	if use() == nil {
		t.Fatal("used twice")
	}
}

func TestDenialRemovesHistory(t *testing.T) {
	a := usePasskeyMode(t)
	dir := t.TempDir()
	setOffline(t, false)
	project := approved(t, a, dir)
	p := raiseDeploy(t, dir, "s2", project)
	if _, _, err := DecidePendingApproval(dir, p.ID, false); err != nil {
		t.Fatal(err)
	}
	setOffline(t, true)
	if p := raiseDeploy(t, dir, "s3", project); p.Status != "pending" {
		t.Fatalf("a denied request ran from history: %s", p.Status)
	}
}
