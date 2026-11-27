package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// developerGit gives the test a developer machine with the given system and global git config, no
// inherited GIT_* settings, and an empty working directory.
func developerGit(t *testing.T, system, global string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(strings.ToUpper(name), "GIT_") {
			t.Setenv(name, "") // restores the original value after the test
			os.Unsetenv(name)
		}
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"GIT_CONFIG_SYSTEM": system, "GIT_CONFIG_GLOBAL": global} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, path)
	}
	t.Chdir(t.TempDir())
}

// childEnv is the broker environment without the developer's GIT_* variables, as the sandbox sees it
// when the developer has not chosen a git config explicitly.
func childEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(strings.ToUpper(entry), "GIT_")
	})
}

func git(t *testing.T, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = append(env, "BAP_IN_BROKER=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func TestIsolatedGitAgreesWithDeveloperAboutLineEndings(t *testing.T) {
	developerGit(t, "[core]\n\tautocrlf = true\n", "")
	// Isolation with nothing passed through: what the sandbox did before.
	isolated := append(childEnv(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")

	git(t, isolated, "init", "--quiet")
	if err := os.WriteFile("f.txt", []byte("a\nb\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git(t, isolated, "add", "f.txt")
	git(t, isolated, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "--quiet", "-m", "lf")
	if err := os.Remove("f.txt"); err != nil {
		t.Fatal(err)
	}
	git(t, isolated, "-c", "core.autocrlf=true", "checkout", "--", "f.txt")
	if got, err := os.ReadFile("f.txt"); err != nil || string(got) != "a\r\nb\r\n" {
		t.Fatalf("checkout wrote %q (%v), want CRLF", got, err)
	}
	// A new timestamp makes git compare content instead of trusting its stat cache.
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes("f.txt", past, past); err != nil {
		t.Fatal(err)
	}

	if got := git(t, isolated, "status", "--porcelain"); !strings.Contains(got, "f.txt") {
		t.Fatalf("mismatch not reproduced: status = %q", got)
	}
	fixed := isolateGitConfig(childEnv(), "git status")
	if got := git(t, fixed, "status", "--porcelain"); got != "" {
		t.Fatalf("status = %q, want clean", got)
	}
	if err := os.WriteFile("f.txt", []byte("a\r\nb\r\nc\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := git(t, fixed, "diff", "--numstat"); got != "1\t0\tf.txt" {
		t.Fatalf("numstat = %q, want one added line", got)
	}
}

func TestOnlyLineEndingSettingsReachTheIsolatedChild(t *testing.T) {
	executable := "[alias]\n\tst = !echo alias\n[core]\n\thooksPath = /tmp/hooks\n\tpager = evil-pager\n" +
		"\tfsmonitor = evil-monitor\n\tsshCommand = evil-ssh\n[filter \"x\"]\n\tclean = evil-clean\n" +
		"[credential]\n\thelper = evil-helper\n"
	developerGit(t, executable+"[core]\n\tautocrlf = false\n\tsafecrlf = warn\n",
		executable+"[core]\n\tautocrlf = Input\n\teol = lf\n")

	env := isolateGitConfig(nil, "git status")
	want := []string{
		"GIT_CONFIG_GLOBAL=NUL", "GIT_CONFIG_NOSYSTEM=1", "XDG_CONFIG_HOME=NUL",
		"GIT_CONFIG_KEY_0=core.autocrlf", "GIT_CONFIG_VALUE_0=input", // global beats system
		"GIT_CONFIG_KEY_1=core.eol", "GIT_CONFIG_VALUE_1=lf",
		"GIT_CONFIG_KEY_2=core.safecrlf", "GIT_CONFIG_VALUE_2=warn",
		"GIT_CONFIG_COUNT=3",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("child env = %q, want %q", env, want)
	}
	listed := git(t, append(childEnv(), env...), "config", "--list")
	if strings.Contains(listed, "evil") || strings.Contains(listed, "alias.") {
		t.Fatalf("executable settings reached the child:\n%s", listed)
	}
}

func TestInvalidLineEndingValuesAreDropped(t *testing.T) {
	developerGit(t, "", "[core]\n\tautocrlf = !evil\n\teol = cr\n\tsafecrlf =\n")
	if env := withGitLineEndings(nil, "git status"); len(env) != 0 {
		t.Fatalf("invalid values passed through: %q", env)
	}
}

func TestRepositoryLineEndingSettingWins(t *testing.T) {
	developerGit(t, "[core]\n\tautocrlf = true\n", "")
	git(t, childEnv(), "init", "--quiet")
	git(t, childEnv(), "config", "core.autocrlf", "false")
	if env := withGitLineEndings(nil, "git status"); len(env) != 0 {
		t.Fatalf("repository setting would be overridden: %q", env)
	}
}

func TestLineEndingsLeaveExplicitAndUnrelatedEnvironmentsAlone(t *testing.T) {
	developerGit(t, "[core]\n\tautocrlf = true\n", "")
	for _, explicit := range []string{"GIT_CONFIG_COUNT=0", "GIT_CONFIG_PARAMETERS='core.eol'='lf'"} {
		if env := withGitLineEndings([]string{explicit}, "git status"); len(env) != 1 {
			t.Errorf("explicit configuration changed: %q", env)
		}
	}
	if env := withGitLineEndings(nil, "dir"); len(env) != 0 {
		t.Errorf("non-git command changed the environment: %q", env)
	}
	chosen := []string{"GIT_CONFIG_GLOBAL=chosen"}
	if env := isolateGitConfig(chosen, "git status"); !slices.Equal(env, chosen) {
		t.Errorf("developer's explicit git config was changed: %q", env)
	}
}
