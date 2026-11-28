package authz

import (
	"reflect"
	"testing"
)

// A POSIX shell runs a quoted program name like any other, so quotes must not change what it needs.
func TestQuotedProgramNameNeedsWhatThePlainNameNeeds(t *testing.T) {
	ws := t.TempDir()
	checks := func(command string) []ZSPActionCheck {
		return ResolveZSPCommandChecks(command, "", "", "", "", ws)
	}
	for _, tc := range []struct{ quoted, plain string }{
		{`"python" script.py`, "python script.py"},
		{`'rm' -rf build`, "rm -rf build"},
		{`"git" push origin main`, "git push origin main"},
		{`"go" test ./...`, "go test ./..."},
		{`"pyth"on script.py`, "python script.py"},
		{`"curl" http://example.com/x`, "curl http://example.com/x"},
		{`'unknown-tool' --run`, "unknown-tool --run"},
		{`X=1 "rm" victim.txt`, "rm victim.txt"},
		{`echo ok && "rm" victim.txt`, "echo ok && rm victim.txt"},
		{`"rm" victim.txt > log.txt`, "rm victim.txt > log.txt"},
	} {
		if got, want := checks(tc.quoted), checks(tc.plain); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v, unquoted %+v", tc.quoted, got, want)
		}
	}
	// Callers that classify the string as written see the program too.
	if got := Decompose("python", `"python" script.py`, "script.py").CanonicalAction; got != "dev:python:exec" {
		t.Errorf("decompose: %q", got)
	}
}

func TestQuotedTextStaysText(t *testing.T) {
	for _, command := range []string{
		`"exists"`, `'missing'`, `"git not found"`, `"=" * 40`, `"Total: " + $n`, `"done" > out.txt`, `"--- files ---"`,
	} {
		pipe, err := ParseAST(command)
		if err != nil || len(pipe.Nodes) != 1 || pipe.Nodes[0].Executable != "write-output" {
			t.Errorf("%q: %+v %v", command, pipe.Nodes, err)
		}
	}
}
