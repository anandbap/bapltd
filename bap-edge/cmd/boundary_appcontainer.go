package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"bap-edge/internal/appcontainer"
	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
)

// runAppContainer is the Windows provider: no admin, no Docker, no WSL. The command runs in an
// AppContainer that can see only the workspace (plus the tool binaries it needs), has no network, and
// reaches the world only through the BAP egress proxy over a unix socket (relay shim inside). A
// non-empty modelSocket adds one more route, to a model gateway listening there (ADR-009).
func runAppContainer(p capability.Profile, argv []string, timeout time.Duration, modelSocket string) error {
	// A profile that was never saved has not been validated.
	if err := p.Validate(); err != nil {
		return err
	}
	cleanup, err := capability.PrepareProtection(p.Workspace)
	if err != nil {
		return err
	}
	defer cleanup()
	protect, err := capability.Protect(p.Workspace)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(p.Workspace))))
	name := "bap.ws." + hex.EncodeToString(sum[:6])

	runDir := filepath.Join(os.TempDir(), fmt.Sprintf("bap-run-%d", os.Getpid()))
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(runDir)
	sock := filepath.Join(runDir, "egress.sock")
	px := egress.New(p, effectLog(), "run")
	px.AllowPrivate = allowPrivateEgressForTest
	stop, err := egress.ServeUnix(px, sock)
	if err != nil {
		return fmt.Errorf("egress proxy: %w", err)
	}
	defer stop()
	shim := []string{self, "__shim", "--socket", sock}
	if modelSocket != "" {
		target, err := modelGatewaySocket(p.Workspace, modelSocket)
		if err != nil {
			return err
		}
		inner := filepath.Join(runDir, "model.sock")
		stopModel, err := egress.ForwardUnix(inner, target)
		if err != nil {
			return fmt.Errorf("model gateway forwarder: %w", err)
		}
		defer stopModel()
		shim = append(shim, "--model-socket", inner)
	}

	readable := []string{self}
	if exe, lerr := exec.LookPath(argv[0]); lerr == nil {
		readable = append(readable, programMounts(exe)...)
	}
	for _, r := range p.ReadOnly {
		readable = append(readable, expandHomeLocal(r))
	}
	tmp := filepath.Join(runDir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	env := []string{"TEMP=" + tmp, "TMP=" + tmp}
	for _, n := range capability.EnvPassthrough(p) {
		if v, ok := os.LookupEnv(n); ok && v != "" {
			env = append(env, n+"="+v)
		}
	}
	code, err := appcontainer.Run(appcontainer.Options{
		Name: name, Dir: p.Workspace, Env: env, Timeout: timeout,
		Argv:     append(append(shim, "--"), argv...),
		Writable: []string{p.Workspace, runDir}, // workspace + this run's socket dir only
		Readable: readable,
		Pin:      protect.Pins, DenyWrite: protect.ReadOnly, DenyRead: protect.Secrets,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("sandboxed command exited with status %d", code)
	}
	return nil
}

// modelGatewaySocket resolves the operator's socket path and checks that something answers there. The
// socket must be outside the workspace, where the contained process could replace it.
func modelGatewaySocket(workspace, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("model socket: %w", err)
	}
	if rel, err := filepath.Rel(workspace, abs); err == nil && filepath.IsLocal(rel) {
		return "", fmt.Errorf("model socket %s is inside the workspace; the contained process could replace it", abs)
	}
	c, err := net.DialTimeout("unix", abs, 2*time.Second)
	if err != nil {
		return "", fmt.Errorf("model socket %s is not reachable: %w", abs, err)
	}
	_ = c.Close()
	return abs, nil
}

// programMounts is what a sandbox needs in order to run exe: its folder, or only the file when the
// folder also holds something the sandbox must not see.
func programMounts(exe string) []string {
	dir := filepath.Dir(exe)
	if err := capability.CheckMount(dir); err != nil {
		return []string{exe}
	}
	return []string{exe, dir}
}

// allowPrivateEgressForTest lets the end-to-end test use a loopback origin; never set in production.
var allowPrivateEgressForTest bool

func expandHomeLocal(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}
