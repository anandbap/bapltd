package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A distribution build must not run a program that was written into the workspace, and a build that
// says nothing is a distribution build (SEC-9).
func TestCopilotReleaseBuildIgnoresWorkspaceBinary(t *testing.T) {
	if AllowDevOverrides != "false" {
		t.Fatalf("a build with no flag allows developer overrides: %q", AllowDevOverrides)
	}
	const name = "bap-fake-edge-for-test"
	work := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	t.Chdir(work)
	if err := os.WriteFile(filepath.Join(work, name), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	original := AllowDevOverrides
	t.Cleanup(func() { AllowDevOverrides = original })

	AllowDevOverrides = "false"
	if got := findBinary(name); got != name {
		t.Fatalf("a distribution build resolved a workspace binary: %q", got)
	}
	AllowDevOverrides = "true"
	if got := findBinary(name); got == name {
		t.Fatal("a developer build should still find the repository build")
	}
}
