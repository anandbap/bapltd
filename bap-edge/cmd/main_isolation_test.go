package cmd

import (
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// registeredHandoff is what the program itself wired up, before tests replace it.
var registeredHandoff func() bool

// isolateFromWorkstation gives the tests their own home directory and pins enforce, so that
// `bap config set --mode audit` on a developer's machine cannot change their results. Pinning the
// environment variable alone is not enough: tests that clear it would read the real config files.
func isolateFromWorkstation() (cleanup func()) {
	os.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	os.Unsetenv("BAP_MODE")
	// Most tests cover the `ask` flow; handoff tests switch it on themselves.
	registeredHandoff = authz.HandoffEnabled
	authz.HandoffEnabled = func() bool { return false }
	// Test binaries re-run as helper processes keep the home directory their test chose for them.
	if os.Getenv("BAP_TEST_ISOLATED") != "" {
		return func() {}
	}
	dir, err := os.MkdirTemp("", "bap-cmd-test-home-")
	if err != nil {
		return func() {}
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
	// `go env -w` settings, such as a corporate GOPROXY, also live under the home directory.
	if os.Getenv("GOENV") == "" {
		if conf, err := os.UserConfigDir(); err == nil {
			os.Setenv("GOENV", filepath.Join(conf, "go", "env"))
		}
	}
	os.Setenv("BAP_TEST_ISOLATED", "1")
	os.Setenv("HOME", dir)
	os.Setenv("USERPROFILE", dir)
	return func() { _ = os.RemoveAll(dir) }
}

// grantDanger stands in for a control plane that switched the given danger-zone options on for this
// machine, for the test and for any broker child process it starts. Only test binaries read the
// variable; the gate itself is proven separately in internal/policystore.
func grantDanger(t *testing.T, ids ...string) {
	t.Helper()
	t.Setenv("BAP_TEST_DANGER_GRANTS", strings.Join(ids, ","))
	old := config.DangerGate
	installTestDangerGrants()
	t.Cleanup(func() { config.DangerGate = old })
}

// installTestDangerGrants applies BAP_TEST_DANGER_GRANTS to this process.
func installTestDangerGrants() {
	list := strings.Split(os.Getenv("BAP_TEST_DANGER_GRANTS"), ",")
	config.DangerGate = func(id string) (bool, string) {
		for _, g := range list {
			if g == id {
				return true, "granted by this test"
			}
		}
		return false, "your control plane has not switched this on for this machine"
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
	cfg := config.ResolveEndpoints()
	if cfg.Locked {
		t.Skip("a locked managed config decides the mode on this machine")
	}
	if cfg.EnforcementMode != "enforce" {
		t.Fatalf("with no mode set, the suite resolved %q from %s", cfg.EnforcementMode, cfg.ModeSource)
	}
}
