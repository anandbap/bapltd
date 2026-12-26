package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestMain gives the tests their own home and state directories. Pinning BAP_ENFORCEMENT_MODE is
// not enough on its own: tests that clear it would fall through to the workstation's config files,
// and `bap config set --mode audit` on a developer's machine would change their results.
func TestMain(m *testing.M) {
	actAsHookOrBapedge()
	os.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	os.Unsetenv("BAP_MODE")
	cleanup := func() {}
	// Test binaries re-run as helper processes keep the directories their test chose for them.
	if os.Getenv("BAP_TEST_ISOLATED") == "" {
		if dir, err := os.MkdirTemp("", "bap-cchook-test-"); err == nil {
			pinGoDirectories()
			os.Setenv("BAP_TEST_ISOLATED", "1")
			os.Setenv("HOME", dir)
			os.Setenv("USERPROFILE", dir)
			os.Setenv("BAP_STATE_DIR", filepath.Join(dir, "state"))
			cleanup = func() { _ = os.RemoveAll(dir) }
		}
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// pinGoDirectories keeps tests that compile binaries using the real module and build caches, whose
// default locations are derived from the home directory.
func pinGoDirectories() {
	if os.Getenv("GOENV") == "" {
		if conf, err := os.UserConfigDir(); err == nil {
			os.Setenv("GOENV", filepath.Join(conf, "go", "env"))
		}
	}
	if os.Getenv("GOPATH") == "" {
		if home, err := os.UserHomeDir(); err == nil {
			os.Setenv("GOPATH", filepath.Join(home, "go"))
		}
	}
	if os.Getenv("GOCACHE") == "" {
		if cache, err := os.UserCacheDir(); err == nil {
			os.Setenv("GOCACHE", filepath.Join(cache, "go-build"))
		}
	}
}

// If this fails, the suite is reading the developer's own configuration again. It re-runs itself
// on a pretend workstation that has been switched to audit mode.
func TestSuiteDoesNotReadTheWorkstationMode(t *testing.T) {
	if os.Getenv("BAP_TEST_AUDIT_WORKSTATION") == "" {
		home := t.TempDir()
		for _, dir := range []string{".bap", "state"} {
			if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, dir, "config.json"), []byte(`{"enforcement_mode":"audit"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		child := exec.Command(os.Args[0], "-test.run=^TestSuiteDoesNotReadTheWorkstationMode$", "-test.count=1")
		child.Env = append(os.Environ(), "BAP_TEST_AUDIT_WORKSTATION=1", "BAP_TEST_ISOLATED=",
			"HOME="+home, "USERPROFILE="+home, "BAP_STATE_DIR="+filepath.Join(home, "state"))
		if out, err := child.CombinedOutput(); err != nil {
			t.Fatalf("on a workstation in audit mode: %v\n%s", err, out)
		}
		return
	}
	t.Setenv("BAP_ENFORCEMENT_MODE", "")
	t.Setenv("BAP_MODE", "")
	original := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = original })
	if got := resolveEnforcementMode(); got != "enforce" {
		t.Fatalf("with no mode set, the suite resolved %q from a file outside the tests", got)
	}
}
