package authz

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runBatch(t *testing.T, dir, ws, command string) (bool, error) {
	t.Helper()
	checks := ResolveZSPCommandChecks(command, strings.Fields(command)[0], "", "", "", ws, "bash")
	_, grant, _, err := AuthorizeSessionCommandBatch(dir, "rules-session", "claude-code", command, ws, checks, false, nil, "bash")
	return err == nil && grant != nil, err
}

func TestLocalGitAndProjectScriptsRun(t *testing.T) {
	handoffOn(t)
	dir, ws := batchFixture(t)
	for _, name := range []string{"check.py", "build.sh"} {
		if err := os.WriteFile(filepath.Join(ws, name), []byte("x\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"git add .", "git commit -m x", "python check.py", "bash build.sh", "./build.sh"} {
		if ran, err := runBatch(t, dir, ws, command); !ran {
			t.Errorf("%q did not run: %v", command, err)
		}
	}
}

// Only a file that is in the project, run as it stands, is a project script.
func TestOtherCodeIsNotAProjectScript(t *testing.T) {
	handoffOn(t)
	dir, ws := batchFixture(t)
	if err := os.WriteFile(filepath.Join(ws, "check.py"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.ToSlash(filepath.Join(t.TempDir(), "other.py"))
	if err := os.WriteFile(outside, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"python -c 1", "python -m check", "python missing.py", "python " + outside,
		"cd sub && python check.py", "PYTHONPATH=x python check.py", "python check.py && rm check.py"} {
		if ran, err := runBatch(t, dir, ws, command); ran || !errors.Is(err, ErrHandoff) {
			t.Errorf("%q: ran = %v, %v", command, ran, err)
		}
	}
}

func TestAPlainPushAsksAndTheStrictestPartWins(t *testing.T) {
	handoffOn(t)
	dir, ws := batchFixture(t)
	for command, handedOver := range map[string]bool{
		"git push": false, "git commit -m x && git push": false,
		"git push -f": true, "git push --force-with-lease": true, "git push origin +main": true,
		"git push origin --delete old": true, "git reset HEAD~1 && git push": true,
	} {
		ran, err := runBatch(t, dir, ws, command)
		if ran || err == nil || errors.Is(err, ErrHandoff) != handedOver {
			t.Errorf("%q: ran = %v, handed over = %v", command, ran, errors.Is(err, ErrHandoff))
		}
	}
}

func TestACommandThatWritesAHookIsHandedOver(t *testing.T) {
	handoffOn(t)
	dir, ws := batchFixture(t)
	for _, command := range []string{"echo x > .git/hooks/pre-commit", "cp x .git/hooks/pre-commit", "git config core.hooksPath tools"} {
		if ran, err := runBatch(t, dir, ws, command); ran || !errors.Is(err, ErrHandoff) {
			t.Errorf("%q: ran = %v, %v", command, ran, err)
		}
	}
}

// A hook runs on the next commit, so writing one is not ordinary editing.
func TestGitHooksAndConfigAreSensitive(t *testing.T) {
	ws := t.TempDir()
	for _, path := range []string{".git/hooks/pre-commit", ".git/config", "sub/.git/hooks/post-merge", ".git/config.worktree"} {
		if _, sensitive, err := SensitiveFile(path, ws, ws); !sensitive || err != nil {
			t.Errorf("%s: %v %v", path, sensitive, err)
		}
	}
	for _, path := range []string{".gitignore", "git/config", ".git/COMMIT_EDITMSG"} {
		if _, sensitive, _ := SensitiveFile(path, ws, ws); sensitive {
			t.Errorf("%s was marked sensitive", path)
		}
	}
}
