package main

import (
	"os"
	"path/filepath"
	"testing"
)

// isolateHookMode leaves only the files a test writes able to decide the mode.
func isolateHookMode(t *testing.T) (work, state string) {
	t.Helper()
	original := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = original })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("BAP_ENFORCEMENT_MODE", "")
	t.Setenv("BAP_MODE", "")
	state = t.TempDir()
	t.Setenv("BAP_STATE_DIR", state)
	work = t.TempDir()
	t.Chdir(work)
	return work, state
}

func writeHookFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHookModeIgnoresARepositoryFile(t *testing.T) {
	work, _ := isolateHookMode(t)
	writeHookFile(t, filepath.Join(work, "bap-config.json"), `{"enforcement_mode":"audit"}`)
	writeHookFile(t, filepath.Join(work, ".bap", "config.json"), `{"enforcement_mode":"audit"}`)
	if got := resolveEnforcementMode(); got != "enforce" {
		t.Fatalf("a repository file switched the hook to %q", got)
	}
}

func TestHookModeFollowsTheWorkstationFileInEveryCheckout(t *testing.T) {
	work, state := isolateHookMode(t)
	writeHookFile(t, filepath.Join(state, "config.json"), `{"enforcement_mode":"audit"}`)
	writeHookFile(t, filepath.Join(work, "bap-config.json"), `{"enforcement_mode":"enforce"}`)
	if got := resolveEnforcementMode(); got != "audit" {
		t.Fatalf("worktree copy overrode the workstation mode: %q", got)
	}
}

func TestHookModeDamagedWorkstationFileEnforces(t *testing.T) {
	_, state := isolateHookMode(t)
	writeHookFile(t, filepath.Join(state, "config.json"), `{"enforcement_mode":"audit"`)
	if got := resolveEnforcementMode(); got != "enforce" {
		t.Fatalf("a damaged file must enforce: %q", got)
	}
}
