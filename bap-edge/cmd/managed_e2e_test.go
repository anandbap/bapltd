package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Builds the real bapedge and interceptor, installs them into a temporary directory and runs
// `managed verify` against them. Opt in with BAP_MANAGED_E2E=1: it compiles two programs.
// The locked configuration path can only be redirected on Windows, so it runs there.
func TestManagedEndToEnd(t *testing.T) {
	if os.Getenv("BAP_MANAGED_E2E") != "1" || runtime.GOOS != "windows" {
		t.Skip("set BAP_MANAGED_E2E=1 on Windows to run")
	}
	src := t.TempDir()
	build := func(module, out, ldflags string) string {
		bin := filepath.Join(src, out)
		c := exec.Command("go", "-C", filepath.Join("..", "..", module), "build", "-ldflags", ldflags, "-o", bin, ".")
		if output, err := c.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", module, err, output)
		}
		return bin
	}
	bapedge := build("bap-edge", "bapedge.exe", "-X bap-edge/pkg/version.AllowDevOverrides=false")
	interceptor := build("cchook", "interceptor.exe", "-X main.AllowDevOverrides=false")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	// Not t.TempDir: bapedge hands reporting to a background process, and Windows refuses to delete
	// a program that is still running, which would fail the test for no reason.
	root, err := os.MkdirTemp("", "bap-managed-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	l := managedLayout{goos: "windows", programData: root,
		installDir: filepath.Join(root, "install"), bapDir: filepath.Join(root, "BAP"),
		claudeDir: filepath.Join(root, "claude"), codexDir: filepath.Join(root, "codex"), copilotDir: filepath.Join(root, "copilot"),
		run: func(string, ...string) error { return nil }}
	if _, err := l.install(managedInstallOptions{clients: managedClients, bapedge: bapedge, interceptor: interceptor,
		policy: filepath.Join("..", "..", "policy.cedar"), controlPlaneURL: server.URL}); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	var out strings.Builder
	l.verify(managedClients, &out, runManagedProbe)
	t.Log("\n" + out.String())
	// The temporary install is writable by whoever runs the test; every other check must pass.
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "FAIL  ") && !strings.Contains(line, "not writable:") && !strings.Contains(line, "cannot add files to:") {
			t.Error(strings.TrimSpace(line))
		}
	}
}
