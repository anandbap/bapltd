package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"bap-edge/internal/config"
	"bap-edge/internal/coverage"
	"bap-edge/internal/state"
)

// These are variables so tests never read the machine's managed install.
var (
	codexLayout                = systemManagedLayout
	codexProbe    managedProbe = runManagedProbe
	codexLookPath              = func() string { return findExecutable([]string{"codex.exe", "codex.cmd", "codex"}) }
)

// refusedCodexArg refuses what could switch the hook or sandbox off, or move the run somewhere the
// hook is not, or run another program under Codex's identity. From `codex --help` and `codex exec --help`, 0.180.0.
func refusedCodexArg(args []string) error {
	refuse := func(arg string) error {
		return fmt.Errorf("%s is not allowed with `bap run codex`: it can switch off or go around BAP's hook", arg)
	}
	for i, a := range args {
		if a == "--" {
			return nil
		}
		name, value, joined := strings.Cut(a, "=")
		switch name {
		case "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust", "--yolo",
			"--disable", "--enable", "--config", "--profile", "--remote", "--remote-auth-token-env", "--cloud", "--env", "--trust",
			"app", "app-server", "mcp-server", "exec-server", "remote-control", "cloud", "features", "agents", "queue", "sandbox", "debug":
			return refuse(name)
		}
		// Short options may carry their value attached: -ckey=value, -pname, -sMODE.
		if strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-p") {
			return refuse(a[:2])
		}
		mode := ""
		switch {
		case a == "-s" || a == "--sandbox":
			if i+1 < len(args) {
				mode = args[i+1]
			}
		case name == "--sandbox" && joined:
			mode = value
		case strings.HasPrefix(a, "-s"):
			mode = strings.TrimPrefix(a[2:], "=")
		}
		if mode == "danger-full-access" {
			return refuse("--sandbox danger-full-access")
		}
	}
	return nil
}

// codexArgs keeps Codex in this process. Without --no-daemon the work happens in a shared background
// server that has no identity, outlives the launcher and keeps its old settings.
func codexArgs(args []string) []string {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--no-daemon" {
			return args
		}
	}
	return append([]string{"--no-daemon"}, args...)
}

// codexExecutable finds the native Codex program. An npm install puts a script on PATH; approval must
// cover Codex itself, not Node or a wrapper, so a script with no single native program is an error.
// For an npm install it also returns the package folder.
func codexExecutable() (bin, packageDir string, err error) {
	found := codexLookPath()
	if found == "" {
		return "", "", fmt.Errorf("Codex CLI not found")
	}
	ext := strings.ToLower(filepath.Ext(found))
	dir := ""
	if ext == ".cmd" || ext == ".bat" {
		dir = filepath.Join(filepath.Dir(found), "node_modules", "@openai", "codex")
	} else {
		resolved, err := filepath.EvalSymlinks(found)
		if err != nil {
			return "", "", err
		}
		if strings.ToLower(filepath.Ext(resolved)) != ".js" {
			bin, err = filepath.Abs(resolved)
			return bin, "", err
		}
		dir = filepath.Dir(filepath.Dir(resolved))
	}
	name := "codex"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	// The package's architecture need not be this bapedge's (x64 bapedge, arm64 Codex), so match any.
	var matches []string
	for _, pattern := range []string{
		filepath.Join(dir, "node_modules", "@openai", "codex-*", "vendor", "*", "bin", name),
		filepath.Join(filepath.Dir(dir), "codex-*", "vendor", "*", "bin", name),
		filepath.Join(dir, "vendor", "*", "bin", name),
	} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			return "", "", err
		}
		matches = append(matches, m...)
	}
	slices.Sort(matches)
	matches = slices.Compact(matches)
	if len(matches) != 1 {
		return "", "", fmt.Errorf("found %d native Codex programs under %s, need exactly one", len(matches), dir)
	}
	return matches[0], dir, nil
}

// RunCodex implements `bap run codex`: a managed install that answers, then a session and an identity,
// or nothing starts.
func RunCodex(args []string) error {
	if envBoolTrue("BAP_AGENT_SANDBOX") {
		return fmt.Errorf("BAP_AGENT_SANDBOX is not supported by bap run codex: unset it, or use bapedge agent")
	}
	if handled, err := reexecUnderWinpty("run", append([]string{"codex"}, args...)); handled {
		return err
	}
	downstream, disabled, _, server, err := parseLauncherArgs(args)
	if err != nil {
		return err
	}
	if disabled {
		return fmt.Errorf("bap run codex requires hooks")
	}
	if err := refusedCodexArg(downstream); err != nil {
		return err
	}
	layout, err := codexLayout()
	if err != nil {
		return err
	}
	if err := layout.codexReady(codexProbe); err != nil {
		return err
	}
	bin, packageDir, err := codexExecutable()
	if err != nil {
		return err
	}
	if len(downstream) == 1 && downstream[0] == "--version" {
		c := exec.Command(bin, "--version")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	session := "sess-codex-" + hex.EncodeToString(nonce)
	if server == "" {
		server = config.ResolveEndpoints().ControlPlaneURL
	}
	if server == "" {
		server = config.DefaultControlPlaneURL
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	repairClaudeLaunchEnvironment()
	fmt.Fprintln(os.Stderr, coverage.Guidance)
	if err := EnsureSessionStarted(session, "codex", os.Getpid(), ""); err != nil {
		return err
	}
	defer func() { _ = EnsureSessionEnded(session, "launcher exited") }()
	mirrors, err := mirrorEnv(os.Getenv("BAP_NEXUS_URL"), filepath.Join(state.Dir(), "mirrors"))
	if err != nil {
		return fmt.Errorf("corporate mirror settings: %w", err)
	}
	child, err := startAgentProcess("codex", "Codex", func() (*exec.Cmd, error) {
		child := exec.CommandContext(ctx, bin, codexArgs(downstream)...)
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		if child.Env, err = agentEnviron(nil); err != nil {
			return nil, err
		}
		child.Env = append(child.Env, "LTD_SOURCE=codex", "BAP_SESSION_ID="+session, "BAP_SERVER_URL="+server, "BAP_CONTROL_PLANE_URL="+server, "BAP_BOUNDARY_GUIDANCE="+coverage.Guidance,
			// Last, so that nothing already on PATH is replaced by what is beside bapedge.
			"PATH="+os.Getenv("PATH")+string(os.PathListSeparator)+filepath.Dir(exe))
		child.Env = append(child.Env, mirrors...)
		if packageDir != "" {
			// What the npm script, which this bypasses, tells Codex about its install.
			child.Env = append(child.Env, "CODEX_MANAGED_PACKAGE_ROOT="+packageDir, "CODEX_MANAGED_BY_NPM=1")
		}
		if layout.programData != "" {
			// Codex's managed settings live under ProgramData; do not let the caller's value move it.
			child.Env = append(child.Env, "ProgramData="+layout.programData)
		}
		return child, nil
	})
	if err != nil {
		return err
	}
	return child.Wait()
}
