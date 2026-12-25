package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGitBashIsFoundFromEveryPlaceGitLives(t *testing.T) {
	root := t.TempDir()
	bash := filepath.Join(root, "bin", "bash.exe")
	if err := os.MkdirAll(filepath.Dir(bash), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bash, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, git := range []string{"cmd/git.exe", "bin/git.exe", "clangarm64/bin/git.exe", "mingw64/bin/git.exe"} {
		if got := gitBash(filepath.Join(root, filepath.FromSlash(git))); got != bash {
			t.Errorf("%s: %q, want %q", git, got, bash)
		}
	}
	if got := gitBash(filepath.Join(t.TempDir(), "cmd", "git.exe")); got != "" {
		t.Errorf("no Git Bash, found %q", got)
	}
}
