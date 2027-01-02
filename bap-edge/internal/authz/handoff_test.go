package authz

import (
	"errors"
	"strings"
	"testing"
)

func handoffOn(t *testing.T) {
	t.Helper()
	previous := HandoffEnabled
	HandoffEnabled = func() bool { return true }
	t.Cleanup(func() { HandoffEnabled = previous })
}

func TestRiskyCommandsAreHandedOverAndOthersAreNot(t *testing.T) {
	handoffOn(t)
	dir, ws := batchFixture(t)
	for command, want := range map[string]bool{
		"git add .":                           false,
		"git commit -m x":                     false,
		"git push":                            false,
		"git -c core.quotepath=false push":    true, // -c can name a program for git to run
		"git stash":                           true,
		"git reset HEAD~1":                    true,
		"git commit --amend -m x":             true,
		"git -c core.hooksPath=x commit -m x": true,
		"rm -r build":                         true,
		"python check.py":                     true, // no such file, so not a project script
		"git status":                          false,
		"go test ./...":                       false,
	} {
		program := strings.Fields(command)[0]
		checks := ResolveZSPCommandChecks(command, program, "", "", "", ws, "bash")
		_, grant, _, err := AuthorizeSessionCommandBatch(dir, "handoff-session", "claude-code", command, ws, checks, false, nil, "bash")
		if got := errors.Is(err, ErrHandoff); got != want {
			t.Errorf("%q: handed over = %v, want %v (%v)", command, got, want, err)
		}
		if want && grant != nil {
			t.Errorf("%q: handed over but a permit was issued", command)
		}
	}
}

func TestRememberedApprovalStillRunsUnderHandoff(t *testing.T) {
	f := newCoachFixture(t)
	p := f.ask(t, "handoff-coach", f.command)
	if _, _, err := DecidePendingApproval(f.zsp, p.ID, true); err != nil {
		t.Fatal(err)
	}
	// On only now: with it on, the fixture's script would run with no approval to remember.
	handoffOn(t)
	if _, err := f.run("handoff-coach", f.command); err != nil {
		t.Fatalf("an approval the developer already gave was handed back to them: %v", err)
	}
}

func TestAskModeRaisesNoHandoff(t *testing.T) {
	dir, ws := batchFixture(t)
	command := "git push"
	_, _, _, err := AuthorizeSessionCommandBatch(dir, "ask-session", "claude-code", command, ws, commandChecks(command, ws), false, nil)
	if err == nil || errors.Is(err, ErrHandoff) {
		t.Fatalf("ask mode changed: %v", err)
	}
}

// A folder named like a read subcommand must not turn a write into a read.
func TestGitDirectoryNamedLikeAReadIsNotARead(t *testing.T) {
	ws := t.TempDir()
	for _, command := range []string{"git -C log push", "git -C status commit -m x"} {
		for _, c := range ResolveZSPCommandChecks(command, "git", "", "", "", ws, "bash") {
			if isLocalReadAction(c.Action) || c.Action == "git:log" || c.Action == "git:status" {
				t.Errorf("%q classified as %s", command, c.Action)
			}
		}
	}
}

func TestStashListingIsARead(t *testing.T) {
	ws := t.TempDir()
	for command, read := range map[string]bool{"git stash list": true, "git stash show": true, "git stash": false, "git stash pop": false} {
		checks := ResolveZSPCommandChecks(command, "git", "", "", "", ws, "bash")
		if len(checks) != 1 || isLocalReadAction(checks[0].Action) != read {
			t.Errorf("%q: %+v, want read = %v", command, checks, read)
		}
	}
}
