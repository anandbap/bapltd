package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeSettings(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func noPath(string) (string, error) { return "", errors.New("not found") }

func TestMissingHookCommandIsReported(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "interceptor.exe")
	settings := writeSettings(t, dir, `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":`+jsonString(missing)+`}]}]}}`)
	got := checkHookCommands([]string{settings}, noPath)
	if len(got) != 1 || got[0].Event != "PreToolUse" || got[0].Command != missing || got[0].Why != "the file does not exist" {
		t.Fatalf("a hook pointing at a missing file must be reported: %+v", got)
	}
	if lines := strings.Join(hookCommandLines(got, 1), "\n"); !strings.Contains(lines, "MISSING") || !strings.Contains(lines, "PreToolUse") {
		t.Errorf("status must say which hook is missing:\n%s", lines)
	}
	if f := hookCommandFindings(got); len(f) != 1 || f[0].Kind != "hook_command_missing" {
		t.Errorf("the review must carry a finding: %+v", f)
	}
}

func TestExistingHookCommandIsNotReported(t *testing.T) {
	dir := t.TempDir()
	adapter := filepath.Join(dir, "bap-hook-adapter.exe")
	if err := os.WriteFile(adapter, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	settings := writeSettings(t, dir, `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":`+jsonString(adapter)+`,"args":[]}]}]}}`)
	if got := checkHookCommands([]string{settings}, noPath); len(got) != 0 {
		t.Fatalf("an existing hook command was reported: %+v", got)
	}
	// The same file without args goes through Git Bash on Windows, which cannot run it.
	shelled := writeSettings(t, t.TempDir(), `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":`+jsonString(adapter)+`}]}]}}`)
	want := 0
	if runtime.GOOS == "windows" {
		want = 1
	}
	if got := checkHookCommands([]string{shelled}, noPath); len(got) != want {
		t.Fatalf("a backslash path run by a shell: got %+v, want %d problem(s)", got, want)
	}
	if lines := strings.Join(hookCommandLines(nil, 1), "\n"); !strings.Contains(lines, "OK") {
		t.Errorf("a clean result must be visible: %s", lines)
	}
}

// The check says only what it can prove: a command built from a variable is left alone.
func TestHookCommandWithAVariableIsNotGuessed(t *testing.T) {
	dir := t.TempDir()
	settings := writeSettings(t, dir, `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter"}]}]}}`)
	if got := checkHookCommands([]string{settings}, noPath); len(got) != 0 {
		t.Fatalf("a command with a variable cannot be checked and must not be reported: %+v", got)
	}
}

func TestBareHookCommandIsLookedUpOnPath(t *testing.T) {
	dir := t.TempDir()
	settings := writeSettings(t, dir, `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bapedge plugin adapter"}]}]}}`)
	found := func(n string) (string, error) {
		if n == "bapedge" {
			return "/bin/bapedge", nil
		}
		return "", errors.New("no")
	}
	if got := checkHookCommands([]string{settings}, found); len(got) != 0 {
		t.Errorf("a command found on PATH was reported: %+v", got)
	}
	if got := checkHookCommands([]string{settings}, noPath); len(got) != 1 || got[0].Why != "not found on PATH" {
		t.Errorf("a command not on PATH must be reported: %+v", got)
	}
}

func TestNoSettingsMeansNothingToCheck(t *testing.T) {
	if got := checkHookCommands([]string{filepath.Join(t.TempDir(), "absent.json")}, noPath); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if l := hookCommandLines(nil, 0); len(l) != 1 || !strings.Contains(l[0], "No Claude Code settings") {
		t.Errorf("%v", l)
	}
}

func jsonString(s string) string {
	b := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
	return `"` + b + `"`
}
