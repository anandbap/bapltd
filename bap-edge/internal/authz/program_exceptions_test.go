package authz

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// exceptionFixture writes a program and records an exception for it.
func exceptionFixture(t *testing.T, name string, args ...string) (command string, e *ProgramException) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("program bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	e = &ProgramException{ID: "acme", Program: name, SHA256: programSHA256(path), Args: args, Owner: "ops@acme.test",
		Reason: "release tool", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	prev := ProgramExceptionProvider
	ProgramExceptionProvider = func() []ProgramException { return []ProgramException{*e} }
	t.Cleanup(func() { ProgramExceptionProvider = prev })
	return filepath.ToSlash(path), e
}

func TestProgramExceptionMatchesOnlyThatFileAsDescribed(t *testing.T) {
	cmd, e := exceptionFixture(t, "acme-tool.exe", "report")
	ws := t.TempDir()
	match := func(command string) *ProgramException { return matchProgramException(command, ws, "bash") }
	if match(cmd+" report --all") == nil {
		t.Fatal("the recorded program with the recorded arguments must match")
	}
	for name, command := range map[string]string{
		"other arguments": cmd + " delete",
		"no arguments":    cmd,
		"chain":           cmd + " report; echo done",
		"redirect":        cmd + " report > out.txt",
		"bare name":       "acme-tool.exe report",
		"credential":      cmd + " report --key=~/.ssh/id_rsa",
		"outside folder":  cmd + " report ../../elsewhere",
	} {
		if match(command) != nil {
			t.Errorf("%s must not match", name)
		}
	}
	inside := filepath.Join(ws, "acme-tool.exe")
	if err := os.WriteFile(inside, []byte("program bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if match(filepath.ToSlash(inside)+" report") != nil {
		t.Error("a copy inside the workspace must not match")
	}
	saved := *e
	e.ExpiresAt = time.Now().Add(-time.Minute).Format(time.RFC3339)
	if match(cmd+" report") != nil {
		t.Error("an expired exception must not match")
	}
	*e = saved
	if err := os.WriteFile(filepath.FromSlash(cmd), []byte("replaced"), 0o700); err != nil {
		t.Fatal(err)
	}
	if match(cmd+" report") != nil {
		t.Error("a changed file must not match")
	}
}

func TestProgramExceptionNeverCoversAnInterpreter(t *testing.T) {
	cmd, _ := exceptionFixture(t, "python3.exe")
	if matchProgramException(cmd+" x.py", t.TempDir(), "bash") != nil {
		t.Fatal("an interpreter runs anything, so it cannot be excepted")
	}
}

func TestProgramExceptionLiftsOnlyTheUnknownProgramApproval(t *testing.T) {
	p := defaultPolicyForTest(t)
	lifts := func(actions ...string) bool {
		res := make([]string, len(actions))
		for i := range res {
			res[i] = "system://local"
		}
		return exceptionLifts(p, actions, res, p.Evaluate(actions, res))
	}
	if !lifts("cli:acme-tool:exec") {
		t.Error("the unknown program's own approval must be lifted")
	}
	for _, other := range []string{"git:push:write", "git:reset:hard", "http:get", "dev:python:exec", "fs:file:delete"} {
		if lifts("cli:acme-tool:exec", other) {
			t.Errorf("%s must still need a person", other)
		}
	}
}

func TestProgramExceptionPermitsThroughTheBroker(t *testing.T) {
	dir, ws := batchFixture(t)
	cmd, e := exceptionFixture(t, "acme-tool.exe")
	run := func() error {
		checks := ResolveZSPCommandChecks(cmd+" status", cmd, "status", "", "", ws)
		_, grant, _, err := AuthorizeSessionCommandBatch(dir, "s-exception", "claude-code", cmd+" status", ws, checks, true, nil, "bash")
		if err == nil && grant.DelegationType != DelegationProgramException {
			t.Errorf("the permit must say it came from an exception, got %q", grant.DelegationType)
		}
		return err
	}
	prevHandoff := HandoffEnabled
	HandoffEnabled = func() bool { return true }
	t.Cleanup(func() { HandoffEnabled = prevHandoff })
	if err := run(); err != nil {
		t.Fatalf("an excepted program must run without a person, handoff on: %v", err)
	}
	e.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := run(); err == nil {
		t.Fatal("without a matching exception the program needs a person")
	}
}
