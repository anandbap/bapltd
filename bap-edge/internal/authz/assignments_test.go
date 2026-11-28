package authz

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitLeadingAssignments(t *testing.T) {
	for _, tc := range []struct{ command, assignments, rest string }{
		{"GOOS=linux go vet ./x", "GOOS=linux", "go vet ./x"},
		{`A=1 B="x y" C='p;q' git push`, `A=1|B="x y"|C='p;q'`, "git push"},
		{"X=$(date -u) make", "X=$(date -u)", "make"},
		{"PATH+=:/opt a[0]=1 tool", "PATH+=:/opt|a[0]=1", "tool"},
		{`EMPTY= "C:\Program Files\t.exe" --v`, "EMPTY=", `"C:\Program Files\t.exe" --v`},
		{`V=a\ b rm x`, `V=a\ b`, "rm x"},
		// Nothing to split off: no assignment, or no program after the assignments.
		{"git push", "", "git push"},
		{"FOO=bar", "", "FOO=bar"},
		{"FOO=bar && git push", "", "FOO=bar && git push"},
		{"FOO=bar >out.txt", "", "FOO=bar >out.txt"},
		{`"A=1" rm x`, "", `"A=1" rm x`},
		{"./a=b.sh now", "", "./a=b.sh now"},
		{"--flag=1 x", "", "--flag=1 x"},
		{"$env:A=1", "", "$env:A=1"},
		{`X="unterminated`, "", `X="unterminated`},
		{`X=trailing\`, "", `X=trailing\`},
	} {
		assignments, rest := SplitLeadingAssignments(tc.command)
		if strings.Join(assignments, "|") != tc.assignments || rest != tc.rest {
			t.Errorf("%q: %q then %q", tc.command, assignments, rest)
		}
	}
}

// A prefix must not change what a command needs: the checks are those of the command without it.
func TestAssignmentPrefixDoesNotChangeRequiredChecks(t *testing.T) {
	ws := t.TempDir()
	checks := func(command string) []ZSPActionCheck {
		return ResolveZSPCommandChecks(command, "", "", "", "", ws)
	}
	for _, command := range []string{
		"git push origin main", "git status", "go test ./...", "go vet ./internal", "gofmt -l .",
		"python script.py", "rm -rf build", "curl http://example.com/x", "npm install left-pad",
		"unknown-tool --run", "./script.sh",
	} {
		want := checks(command)
		for _, prefix := range []string{"GOOS=linux ", `A=1 B="x y" `, "PATH+=:bin "} {
			if got := checks(prefix + command); !reflect.DeepEqual(got, want) {
				t.Errorf("%q: %+v, without the prefix %+v", prefix+command, got, want)
			}
		}
		compound := "GOOS=linux " + command + " && GOOS=darwin " + command
		if got, want := checks(compound), checks(command+" && "+command); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v, without the prefixes %+v", compound, got, want)
		}
	}
}

func TestAssignmentPrefixedCommandsAreNotReads(t *testing.T) {
	ws := t.TempDir()
	for command, action := range map[string]string{
		"X=1 git push origin main": "git:push:write",
		"X=1 python script.py":     "dev:python:exec",
		"X=1 rm victim.txt":        "fs:file:delete",
		"X=1 go vet ./x":           "dev:go:vet",
		// A command substitution inside an assignment still runs, alone or in a prefix.
		"X=$(git push) echo hi": "git:push:write",
		"X=$(git push)":         "git:push:write",
	} {
		var actions []string
		for _, check := range ResolveZSPCommandChecks(command, "", "", "", "", ws) {
			actions = append(actions, check.Action)
		}
		if !containsExact(actions, action) {
			t.Errorf("%q needs %q, got %v", command, action, actions)
		}
		if IsAutomaticBatchCandidate(command, ws, "bash") && action != "dev:go:vet" {
			t.Errorf("%q must not be granted automatically", command)
		}
	}
	// Callers that classify a whole command string see the program too.
	if got := Decompose("go", "GOOS=linux go vet ./x", "vet ./x").CanonicalAction; got != "dev:go:vet" {
		t.Errorf("decompose: %q", got)
	}
	if got := ClassifyCommand("X=1", []string{"rm", "x"}, "X=1 rm x", false); got.CanonicalExec != "rm" || got.IsExpression {
		t.Errorf("classify: %+v", got)
	}
}

func TestPlainAssignmentsStayReads(t *testing.T) {
	ws := t.TempDir()
	for _, command := range []string{"FOO=bar", `export FOO="a b"`, "A=1 B=2"} {
		got := ResolveZSPCommandChecks(command, "", "", "", "", ws)
		if len(got) != 1 || got[0].Action != "fs:file:read" {
			t.Errorf("%q: %+v", command, got)
		}
	}
}

// A file whose path contains "=" is a program, not an assignment.
func TestPathContainingEqualsIsAProgram(t *testing.T) {
	for _, command := range []string{"./a=b.sh", `C:\tmp\a=b.exe`, "tools/x=1"} {
		got := ClassifyCommand(command, []string{command}, command, false)
		if got.IsExpression || got.ActionType == "read" {
			t.Errorf("%q: %+v", command, got)
		}
	}
}
