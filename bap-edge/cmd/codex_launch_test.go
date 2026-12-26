package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"bap-edge/internal/identityd"
)

func TestRefusedCodexArgs(t *testing.T) {
	for _, args := range [][]string{
		{"--dangerously-bypass-approvals-and-sandbox"}, {"--dangerously-bypass-hook-trust"}, {"--yolo"},
		{"--disable", "hooks"}, {"--disable=hooks"}, {"--enable", "x"}, {"-c", "a=b"}, {"-ca=b"}, {"--config=a=b"},
		{"-p", "mine"}, {"--profile=mine"}, {"features", "disable", "hooks"}, {"cloud"}, {"sandbox", "cmd"}, {"debug"}, {"exec", "--trust"}, {"--remote", "ws://h:1"}, {"--cloud"}, {"app-server"}, {"queue"},
		{"-s", "danger-full-access"}, {"-sdanger-full-access"}, {"--sandbox=danger-full-access"},
		{"exec", "--sandbox", "danger-full-access"},
	} {
		if refusedCodexArg(args) == nil {
			t.Errorf("%q was allowed", args)
		}
	}
	for _, args := range [][]string{
		nil, {"--sandbox", "read-only"}, {"-sworkspace-write"}, {"exec", "fix the test"}, {"-m", "some-model"},
		{"-C", "dir"}, {"--", "--yolo"},
	} {
		if err := refusedCodexArg(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestCodexRunsWithoutItsBackgroundServer(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{nil, []string{"--no-daemon"}},
		{[]string{"resume"}, []string{"--no-daemon", "resume"}},
		{[]string{"--no-daemon"}, []string{"--no-daemon"}},
		{[]string{"--", "--no-daemon"}, []string{"--no-daemon", "--", "--no-daemon"}},
	} {
		if got := codexArgs(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%q = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCodexExecutableIsTheNativeProgram(t *testing.T) {
	old := codexLookPath
	defer func() { codexLookPath = old }()
	dir := t.TempDir()
	script := filepath.Join(dir, "codex.cmd")
	codexLookPath = func() string { return script }
	if _, _, err := codexExecutable(); err == nil {
		t.Fatal("a script with no native program was accepted")
	}
	name := "codex"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	native := filepath.Join(dir, "node_modules", "@openai", "codex", "node_modules", "@openai", "codex-win32-arm64", "vendor", "aarch64", "bin", name)
	if err := os.MkdirAll(filepath.Dir(native), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(native, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, root, err := codexExecutable(); err != nil || got != native || root != filepath.Join(dir, "node_modules", "@openai", "codex") {
		t.Fatalf("got %q in %q, %v; want %q", got, root, err, native)
	}
}

func TestCodexDoesNotStartWithoutAManagedInstall(t *testing.T) {
	oldLayout, oldLook := codexLayout, codexLookPath
	defer func() { codexLayout, codexLookPath = oldLayout, oldLook }()
	empty, _, _ := managedTestLayout(t)
	codexLayout = func() (managedLayout, error) { return empty, nil }
	codexLookPath = func() string { t.Fatal("went on to find Codex"); return "" }
	t.Setenv("BAP_AGENT_SANDBOX", "")
	if err := RunCodex(nil); err == nil || !strings.Contains(err.Error(), "not ready to be governed") {
		t.Fatalf("got %v", err)
	}
}

func TestUnapprovedCodexNeverRuns(t *testing.T) {
	oldRun, oldPrompt := restrictedRun, canPrompt
	defer func() { restrictedRun, canPrompt = oldRun, oldPrompt }()
	restrictedRun = func(*unapproved, []string, string) error { t.Fatal("ran restricted"); return nil }
	canPrompt = func() bool { return false }
	for _, decision := range []string{identityd.DecisionPending, identityd.DecisionUnknown} {
		u := &unapproved{definition: "codex", program: "codex.exe", refusal: &identityd.Refusal{Decision: decision}}
		if err := runUnapproved(u, nil, false); err == nil || !strings.Contains(err.Error(), "codex was not started") {
			t.Errorf("%s: %v", decision, err)
		}
	}
}
