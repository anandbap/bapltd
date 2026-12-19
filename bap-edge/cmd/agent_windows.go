//go:build windows

package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"bap-edge/internal/appcontainer"
	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/identityd"
	"bap-edge/internal/state"
)

func runBoxedAgent(o agentOptions) error {
	if o.confine || o.bapsh {
		return errors.New("--bapsh and --confine require Linux Landlock/mount overlays and are not yet supported on Windows")
	}
	if pathContains(o.profile.Workspace, state.Dir()) {
		return fmt.Errorf("the workspace %s contains BAP's own state folder (%s); use a project folder", o.profile.Workspace, state.Dir())
	}
	addr, err := ensureIdentityService(identityAddr(o.addr))
	if err != nil {
		return err
	}
	data, err := identityd.Do(addr, "/v1/socket", nil)
	if err != nil {
		return fmt.Errorf("%w\nIf the identity service was started by an older bapedge, restart it", err)
	}
	var svc struct {
		Socket string `json:"socket"`
	}
	if json.Unmarshal(data, &svc) != nil || svc.Socket == "" {
		return errors.New("the identity service did not say where its socket for boxed agents is")
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	runDir, err := os.MkdirTemp("", "bap-agent-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(runDir)

	var shimArgs []string
	if len(o.profile.EgressAllow) > 0 {
		egressSock := filepath.Join(runDir, "egress.sock")
		stop, err := egress.ServeUnix(egress.New(o.profile, effectLog(), "agent"), egressSock)
		if err != nil {
			return fmt.Errorf("egress proxy: %w", err)
		}
		defer stop()
		shimArgs = append(shimArgs, "--socket", egressSock)
	}
	if o.gateway != "" {
		gwSock := filepath.Join(runDir, "gateway.sock")
		stop, err := egress.ForwardTCP(gwSock, o.gateway)
		if err != nil {
			return fmt.Errorf("gateway forwarder: %w", err)
		}
		defer stop()
		shimArgs = append(shimArgs, "--gateway-socket", gwSock)
	}

	resolvedCmd := append([]string(nil), o.command...)
	readable := []string{self, filepath.Dir(svc.Socket)}
	if exe, lerr := exec.LookPath(resolvedCmd[0]); lerr == nil {
		if abs, aerr := filepath.Abs(exe); aerr == nil {
			exe = abs
		}
		resolvedCmd[0] = exe
		readable = append(readable, exe, filepath.Dir(exe))
		if realExe, serr := filepath.EvalSymlinks(exe); serr == nil && realExe != exe {
			readable = append(readable, realExe, filepath.Dir(realExe))
		}
		lower := strings.ToLower(exe)
		if strings.HasSuffix(lower, ".cmd") || strings.HasSuffix(lower, ".bat") {
			if nodeExe, nerr := exec.LookPath("node"); nerr == nil {
				readable = append(readable, nodeExe, filepath.Dir(nodeExe))
			}
		}
	}
	for _, r := range o.profile.ReadOnly {
		readable = append(readable, expandHomeLocal(r))
	}

	argv := resolvedCmd
	if len(shimArgs) > 0 {
		argv = append(append([]string{self, "__shim"}, shimArgs...), "--")
		argv = append(argv, resolvedCmd...)
	}

	sandboxHome, err := persistentAgentHome(o.definition, runDir)
	if err != nil {
		return err
	}
	sandboxCodexHome := filepath.Join(sandboxHome, ".codex")
	sandboxClaudeHome := filepath.Join(sandboxHome, ".claude")
	sandboxAppData := filepath.Join(sandboxHome, "AppData", "Roaming")
	sandboxLocalAppData := filepath.Join(sandboxHome, "AppData", "Local")
	for _, d := range []string{sandboxHome, sandboxCodexHome, sandboxClaudeHome, sandboxAppData, sandboxLocalAppData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}

	env := []string{
		identityd.AddrEnv + "=unix:" + svc.Socket,
		"HOME=" + sandboxHome,
		"USERPROFILE=" + sandboxHome,
		"CODEX_HOME=" + sandboxCodexHome,
		"CLAUDE_CONFIG_DIR=" + sandboxClaudeHome,
		"APPDATA=" + sandboxAppData,
		"LOCALAPPDATA=" + sandboxLocalAppData,
		"TEMP=" + o.profile.Workspace,
		"TMP=" + o.profile.Workspace,
	}
	seenEnv := map[string]bool{
		strings.ToUpper(identityd.AddrEnv): true,
		"HOME":                             true,
		"USERPROFILE":                      true,
		"CODEX_HOME":                       true,
		"CLAUDE_CONFIG_DIR":                true,
		"APPDATA":                          true,
		"LOCALAPPDATA":                     true,
		"TEMP":                             true,
		"TMP":                              true,
	}
	if vol := filepath.VolumeName(sandboxHome); vol != "" {
		env = append(env, "HOMEDRIVE="+vol, "HOMEPATH="+strings.TrimPrefix(sandboxHome, vol))
		seenEnv["HOMEDRIVE"] = true
		seenEnv["HOMEPATH"] = true
	}
	for _, n := range append([]string{"SystemRoot", "ComSpec", "PATHEXT"}, capability.EnvPassthrough(o.profile)...) {
		key := strings.ToUpper(n)
		if seenEnv[key] {
			continue
		}
		if v, ok := os.LookupEnv(n); ok && v != "" {
			env = append(env, n+"="+v)
			seenEnv[key] = true
		}
	}

	sum := sha256.Sum256([]byte(strings.ToLower(o.definition) + "\x00" + strings.ToLower(filepath.Clean(o.profile.Workspace))))
	profileName := "bap.agent." + hex.EncodeToString(sum[:6])

	proc, err := appcontainer.Start(appcontainer.Options{
		Name:     profileName,
		Dir:      o.profile.Workspace,
		Env:      env,
		Argv:     argv,
		Writable: []string{o.profile.Workspace, runDir, sandboxHome, svc.Socket},
		Readable: readable,
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
	})
	if err != nil {
		return err
	}
	defer proc.Close()

	data, err = identityd.Do(addr, "/v1/start", map[string]any{"definition": o.definition, "pid": proc.PID()})
	if err != nil {
		proc.Kill()
		return err
	}
	var started struct {
		ID string `json:"instance_id"`
	}
	if json.Unmarshal(data, &started) != nil || started.ID == "" {
		proc.Kill()
		return errors.New("the identity service did not return the new agent's ID")
	}
	if usable, err := agentUsable(addr, started.ID); err != nil || !usable {
		proc.Kill()
		if err == nil {
			err = errors.New("the agent was revoked before it started")
		}
		return fmt.Errorf("cannot watch for this agent being revoked: %w", err)
	}
	if err := proc.Release(); err != nil {
		proc.Kill()
		return err
	}

	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		warned := false
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			usable, err := agentUsable(addr, started.ID)
			switch {
			case err != nil:
				if !warned {
					fmt.Fprintf(os.Stderr, "bap: cannot check whether this agent was revoked, still trying: %v\n", err)
					warned = true
				}
			case !usable:
				fmt.Fprintln(os.Stderr, "bap: this agent was revoked. Stopping it and everything it started.")
				proc.Kill()
				return
			default:
				warned = false
			}
		}
	}()

	code, err := proc.Wait(0)
	close(done)
	if err != nil {
		return err
	}
	if code != 0 {
		os.RemoveAll(runDir)
		os.Exit(code)
	}
	return nil
}

// persistentAgentHome returns a dedicated, per-agent sandbox home directory under
// %LOCALAPPDATA%\BAP\agent-homes\<definition> so CLI logins (Codex, Claude Code, etc.) persist
// across runs without exposing the user's real profile or BAP's state directory.
func persistentAgentHome(definition, fallbackDir string) (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return filepath.Join(fallbackDir, "home"), nil
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(definition)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := b.String()
	if name == "" {
		name = "agent"
	}
	dir := filepath.Join(base, "BAP", "agent-homes", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}
