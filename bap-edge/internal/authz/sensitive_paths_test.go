package authz

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"bap-edge/pkg/types"
)

func TestSensitiveFileBuiltins(t *testing.T) {
	_, ws := batchFixture(t)
	for _, p := range []string{
		".github/workflows/ci.yml", ".GitHub/Workflows/CI.yml", "sub/.github/actions/x/action.yml", "CODEOWNERS",
		"docs/CODEOWNERS", ".github", ".github/workflows", filepath.Join(ws, ".github", "workflows", "ci.yml"),
	} {
		if _, ok, err := SensitiveFile(p, ws, ws); !ok || err != nil {
			t.Errorf("%s: sensitive=%v err=%v", p, ok, err)
		}
	}
	for _, p := range []string{".github/dependabot.yml", "workflows/ci.yml", "main.go", "CODEOWNERS.md", ".", ""} {
		if _, ok, err := SensitiveFile(p, ws, ws); ok || err != nil {
			t.Errorf("%q: sensitive=%v err=%v", p, ok, err)
		}
	}
}

func TestSensitiveChecks(t *testing.T) {
	_, ws := batchFixture(t)
	for _, args := range [][]string{
		{"cp", "new.yml", ".github/workflows/ci.yml"}, {"rm", ".github/workflows/ci.yml"},
		{"sed", "-i", "s/a/b/", ".github/workflows/ci.yml"}, {"git", "mv", ".github/workflows/ci.yml", "old.yml"},
		{"git", "-C", ".github", "rm", "workflows/ci.yml"},
	} {
		checks := SensitiveChecks(args, ws, ws)
		if len(checks) == 0 || checks[0].CanonicalResource != "repofile://.github/workflows/ci.yml" || checks[0].Action != SensitiveWriteAction {
			t.Errorf("%v: %v", args, checks)
		}
	}
	if checks := SensitiveChecks([]string{"cat", ".github/workflows/ci.yml"}, ws, ws); len(checks) != 0 {
		t.Errorf("a read asked: %v", checks)
	}
}

func TestSensitiveFloorAndExactResource(t *testing.T) {
	policy, err := DefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	ev := policy.Evaluate([]string{SensitiveWriteAction}, []string{"repofile://.github/workflows/ci.yml"})
	if len(ev.Denied) != 0 || len(ev.NeedsApproval) != 1 || !ev.NeedsApproval[0].NoAutoApprove {
		t.Fatalf("%+v", ev)
	}
	if ev = policy.Evaluate([]string{SensitiveUnknownAction}, []string{"repofile://x"}); len(ev.Denied) != 1 {
		t.Fatalf("an unreadable list was not denied: %+v", ev)
	}
	if resourceMatchesGrant("repofile://ci.yml", "repofile://ci.yml.bak") || resourceMatchesGrant("workspace://current", "repofile://ci.yml") {
		t.Fatal("a sensitive resource matched by prefix")
	}
}

func TestSensitiveListUnreadableRefuses(t *testing.T) {
	_, ws := batchFixture(t)
	previous := CompanySensitivePaths
	CompanySensitivePaths = func() ([]string, error) { return []string{"deploy/prod.yml", "infra/"}, nil }
	for p, want := range map[string]bool{"deploy/prod.yml": true, "Infra/main.tf": true, "deploy/test.yml": false} {
		if _, got, err := SensitiveFile(p, ws, ws); err != nil || got != want {
			t.Errorf("%s: sensitive = %v (%v), want %v", p, got, err, want)
		}
	}
	CompanySensitivePaths = func() ([]string, error) { return nil, errors.New("expired") }
	t.Cleanup(func() { CompanySensitivePaths = previous })
	action, _, _ := ResolveZSPActionAndResource("", "", "", "Write", "main.go", ws)
	if action != SensitiveUnknownAction {
		t.Fatalf("action = %s", action)
	}
}

func TestFileRuleCoversOneFile(t *testing.T) {
	dir, ws := batchFixture(t)
	edit := func(session, file, id string) error {
		_, _, _, err := AuthorizeNativeToolInvocation(dir, session, "test", "Edit", filepath.Join(ws, ".github", "workflows", file), ws, nativeCall(id, id))
		return err
	}
	if edit("s1", "ci.yml", "a") == nil {
		t.Fatal("a sensitive edit ran without a person")
	}
	rule := PendingApproval{ID: "req-test", SessionID: "s1", ClientType: "test", Status: "approved", Workspace: ws,
		Actions: []string{SensitiveWriteAction}, Resources: []string{"repofile://.github/workflows/ci.yml"}}
	if _, err := ApproveForSession(dir, rule, time.Hour, "dev"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "c"} {
		if err := edit("s1", "ci.yml", id); err != nil {
			t.Fatalf("edit %s: %v", id, err)
		}
	}
	if edit("s1", "release.yml", "d") == nil || edit("s2", "ci.yml", "e") == nil {
		t.Fatal("the rule covered another file or session")
	}
	rule.Command = "rm .github/workflows/ci.yml"
	if _, ok := SessionApprovableFile(rule); ok {
		t.Fatal("a command may not have a file rule")
	}
}

func TestSensitiveNeedsItsOwnApproval(t *testing.T) {
	dir, ws := batchFixture(t)
	ci := filepath.Join(ws, ".github", "workflows", "ci.yml")
	edit := func(id string) error {
		invocation := NativeToolInvocation{}
		if id != "" {
			invocation = nativeCall(id, id)
		}
		_, _, _, err := AuthorizeNativeToolInvocation(dir, "s1", "test", "Edit", ci, ws, invocation)
		return err
	}
	if _, _, err := SubmitTaskEnvelope(dir, "s1", "test", "TASK_EXECUTION", "edit", "edit", []string{"fs:file:write"}, []string{"workspace://current"}, "", 25, time.Minute); err != nil {
		t.Fatal(err)
	}
	if edit("a") == nil || edit("") == nil {
		t.Fatal("an ordinary edit grant covered a workflow")
	}
	// A protected file in the same folder stays ungrantable.
	_, _, _, err := AuthorizeNativeToolInvocation(dir, "s1", "test", "Write", filepath.Join(ws, ".github", "workflows", "CLAUDE.md"), ws, nativeCall("p", "p"))
	if !errors.Is(err, ErrNativeUngrantable) {
		t.Fatalf("protected file: %v", err)
	}
	ask := PendingApproval{SessionID: "s1", ClientType: "test", Mission: "TASK_EXECUTION", Goal: "edit ci.yml", Workspace: ws,
		Actions: []string{SensitiveWriteAction}, Resources: []string{"repofile://.github/workflows/ci.yml"}, MaxUses: 1, TTLSeconds: 300}
	pending, err := RaisePendingApproval(dir, ask)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecidePendingApproval(dir, pending.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := edit("b"); err != nil {
		t.Fatalf("the approved change was refused: %v", err)
	}
	if edit("c") == nil {
		t.Fatal("one approval covered two changes")
	}
}

func TestFileRuleTypeAloneAndCommandsAreNotEnough(t *testing.T) {
	dir, ws := batchFixture(t)
	resource := []string{"repofile://.github/workflows/ci.yml"}
	// Naming the delegation type without a stored rule authorizes nothing.
	if _, _, err := submitTaskEnvelopeBound(dir, "s1", "test", "TASK_EXECUTION", "edit", "edit", []string{SensitiveWriteAction}, resource,
		"dev", DelegationFileRule, 1, time.Minute, &types.TaskGrant{WorkspaceRoot: canonicalBatchWorkspace(ws)}); err == nil {
		t.Fatal("the delegation type alone minted a permit")
	}
	// Step-up auto-approve never grants it.
	if _, _, err := submitTaskEnvelopeBound(dir, "s1", "test", "TASK_EXECUTION", "edit", "edit", []string{SensitiveWriteAction}, resource,
		"dev", DelegationAutoApprove, 1, time.Minute, nil); !errors.Is(err, ErrHighRiskApprovalRequired) {
		t.Fatalf("step-up auto-approve: %v", err)
	}
	rule := PendingApproval{ID: "req-test", SessionID: "s1", ClientType: "test", Status: "approved", Workspace: ws,
		Actions: []string{SensitiveWriteAction}, Resources: resource}
	if _, err := ApproveForSession(dir, rule, time.Hour, "dev"); err != nil {
		t.Fatal(err)
	}
	command := "rm .github/workflows/ci.yml"
	if _, _, _, err := AuthorizeSessionCommandBatch(dir, "s1", "test", command, ws, ResolveZSPCommandChecks(command, "", "", "", "", ws), true, nil); err == nil {
		t.Fatal("a file rule covered a command")
	}
	// The rule works for a client with no invocation ID, and ends with the session.
	edit := func() error {
		_, _, _, err := AuthorizeNativeToolInvocation(dir, "s1", "test", "Edit", filepath.Join(ws, ".github", "workflows", "ci.yml"), ws, NativeToolInvocation{})
		return err
	}
	if err := edit(); err != nil {
		t.Fatal(err)
	}
	if _, err := ForgetSessionRules(dir, "s1"); err != nil {
		t.Fatal(err)
	}
	if edit() == nil {
		t.Fatal("the rule outlived the session")
	}
}

func TestSensitiveToolAndShellChecks(t *testing.T) {
	_, ws := batchFixture(t)
	for _, tool := range []string{"Write", "Edit", "MultiEdit", "create_file", "delete_file"} {
		if action, _, _ := ResolveZSPActionAndResource("", "", "", tool, ".github/workflows/ci.yml", ws); action != SensitiveWriteAction {
			t.Errorf("%s: %s", tool, action)
		}
	}
	for _, tool := range []string{"Read", "view_file", "read_file", "show_file", "get_file"} {
		if action, _, _ := ResolveZSPActionAndResource("", "", "", tool, ".github/workflows/ci.yml", ws); action == SensitiveWriteAction {
			t.Errorf("%s asked for approval", tool)
		}
	}
	// A protected file stays refused; it is not turned into something a person can approve.
	if action, _, _ := ResolveZSPActionAndResource("", "", "", "Write", ".github/workflows/CLAUDE.md", ws); action != "fs:file:write" {
		t.Errorf("protected file: %s", action)
	}
	for _, command := range []string{"cp a.yml .github/workflows/ci.yml", "echo x > .github/workflows/ci.yml", "git status && rm CODEOWNERS"} {
		found := false
		for _, c := range ResolveZSPCommandChecks(command, "", "", "", "", ws) {
			found = found || c.Action == SensitiveWriteAction
		}
		if !found {
			t.Errorf("%s: no sensitive check", command)
		}
	}
}
