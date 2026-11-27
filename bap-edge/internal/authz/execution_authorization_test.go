package authz

import (
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/pkg/types"
)

func executionFixture(t *testing.T, script string, actions ...string) (*ExecutionAuthorization, string) {
	t.Helper()
	ws := t.TempDir()
	fields := strings.Fields(script)
	checks := ResolveZSPCommandChecks(script, fields[0], strings.Join(fields[1:], " "), "", "", ws)
	grant := &types.TaskGrant{AllowedActions: actions, AllowedResources: []string{"workspace://current"}}
	return NewExecutionAuthorization(grant, checks, ws, "sess-execution"), ws
}

func TestExecutionAuthorizationEntryIsSpentOnce(t *testing.T) {
	a, ws := executionFixture(t, "rm a.txt; rm b.txt", "fs:file:delete")
	for i, target := range []string{"a.txt", "b.txt"} {
		if !a.Spend([]string{"rm", target}, ws, "sess-execution") {
			t.Fatalf("authorized command %d must be covered", i)
		}
	}
	if a.Spend([]string{"rm", "c.txt"}, ws, "sess-execution") {
		t.Fatal("a third delete was never authorized")
	}
}

func TestExecutionAuthorizationDoesNotCoverOtherOperations(t *testing.T) {
	a, ws := executionFixture(t, "rm a.txt", "fs:file:delete")
	outside := filepath.ToSlash(filepath.Join(t.TempDir(), "x.txt"))
	for _, args := range [][]string{
		{"cp", "a.txt", "b.txt"},
		{"fixture-unknown-tool"},
		{"rm", outside},
	} {
		if a.Spend(args, ws, "sess-execution") {
			t.Errorf("%v must need its own grant", args)
		}
	}
	if !a.Spend([]string{"rm", "a.txt"}, ws, "sess-execution") {
		t.Fatal("refused commands must not use up the authorized entry")
	}
}

func TestExecutionAuthorizationNeverExceedsTheGrant(t *testing.T) {
	a, ws := executionFixture(t, "rm a.txt", "fs:file:write")
	if a.Spend([]string{"rm", "a.txt"}, ws, "sess-execution") {
		t.Fatal("a check the grant does not cover must not be recorded")
	}
	var none *ExecutionAuthorization
	if none.Spend([]string{"rm", "a.txt"}, ws, "sess-execution") || NewExecutionAuthorization(nil, nil, ws, "s") != nil {
		t.Fatal("no consumed grant must cover nothing")
	}
}

func TestExecutionAuthorizationKeepsQuotedArgumentWhole(t *testing.T) {
	ws := t.TempDir()
	script := `git commit -m "fix; cleanup"`
	checks := ResolveZSPCommandChecks(script, "git", `commit -m "fix; cleanup"`, "", "", ws)
	grant := &types.TaskGrant{AllowedActions: []string{"git:commit:write"}, AllowedResources: []string{"workspace://current"}}
	a := NewExecutionAuthorization(grant, checks, ws, "s")
	if !a.Spend([]string{"git", "commit", "-m", "fix; cleanup"}, ws, "s") {
		t.Fatalf("one quoted argument must stay one command: %+v", checks)
	}
}
