package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProductionRefusesKeysInsideGitTree(t *testing.T) {
	for _, worktree := range []bool{false, true} {
		root := t.TempDir()
		git := filepath.Join(root, ".git")
		if worktree {
			if err := os.WriteFile(git, []byte("gitdir: elsewhere"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Mkdir(git, 0700); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root, "nested")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BAP_KEY_DIR", dir)
		if err := validateStartupTLS("prod", "cert", filepath.Join(dir, "fixture"), false); err == nil {
			t.Error("accepted private material inside a Git working tree")
		}
	}
}

func TestAdminTokenNotReadFromParentDir(t *testing.T) {
	for _, path := range adminCredentialCandidates() {
		if filepath.Dir(path) == ".." {
			t.Fatal("startup searches the parent directory for an admin credential")
		}
	}
}
