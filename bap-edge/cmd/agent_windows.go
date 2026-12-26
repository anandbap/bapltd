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

	"bap-edge/internal/appcontainer"
	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/identityd"
	"bap-edge/internal/state"
)

func runBoxedAgent(o agentOptions) error {
	if o.onEnd == nil {
		o.onEnd = func() {}
	}
	defer o.onEnd()
	if o.confine || o.bapsh {
		return errors.New("--bapsh and --confine require Linux Landlock/mount overlays and are not yet supported on Windows")
	}
	if pathContains(o.profile.Workspace, state.Dir()) {
		return fmt.Errorf("the workspace %s contains BAP's own state folder (%s); use a project folder", o.profile.Workspace, state.Dir())
	}
	// An unapproved program is not registered, so it gets no identity service and no socket to it.
	var addr, socket string
	if o.localID == "" {
		var err error
		if addr, err = ensureIdentityService(identityAddr(o.addr)); err != nil {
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
		socket = svc.Socket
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
	readable := []string{self}
	if socket != "" {
		readable = append(readable, filepath.Dir(socket))
	}
	if exe, lerr := exec.LookPath(resolvedCmd[0]); lerr == nil {
		if abs, aerr := filepath.Abs(exe); aerr == nil {
			exe = abs
		}
		resolvedCmd[0] = exe
		readable = append(readable, programMounts(exe)...)
		if realExe, serr := filepath.EvalSymlinks(exe); serr == nil && realExe != exe {
			readable = append(readable, programMounts(realExe)...)
		}
		lower := strings.ToLower(exe)
		if strings.HasSuffix(lower, ".cmd") || strings.HasSuffix(lower, ".bat") {
			if nodeExe, nerr := exec.LookPath("node"); nerr == nil {
				readable = append(readable, programMounts(nodeExe)...)
			}
		}
	}
	for _, r := range o.profile.ReadOnly {
		readable = append(readable, expandHomeLocal(r))
	}

	argv := resolvedCmd
	if o.noChildren {
		// First, where ParseShimArgs looks for it. The shim sets this on the agent, not on itself.
		shimArgs = append([]string{"--no-children"}, shimArgs...)
	}
	if len(shimArgs) > 0 {
		argv = append(append([]string{self, "__shim"}, shimArgs...), "--")
		argv = append(argv, resolvedCmd...)
	}

	sandboxHome, err := persistentAgentHome(o.definition, o.profile.Workspace, runDir)
	if err != nil {
		return err
	}
	// Temporary files go in this run's folder, not into the project.
	tmp := filepath.Join(runDir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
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
		"HOME=" + sandboxHome,
		"USERPROFILE=" + sandboxHome,
		"CODEX_HOME=" + sandboxCodexHome,
		"CLAUDE_CONFIG_DIR=" + sandboxClaudeHome,
		"APPDATA=" + sandboxAppData,
		"LOCALAPPDATA=" + sandboxLocalAppData,
		"TEMP=" + tmp,
		"TMP=" + tmp,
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

	cleanup, err := capability.PrepareProtection(o.profile.Workspace)
	if err != nil {
		return err
	}
	defer cleanup()
	protect, err := capability.Protect(o.profile.Workspace)
	if err != nil {
		return err
	}

	pins, writable := protect.Pins, []string{o.profile.Workspace, runDir, sandboxHome}
	if socket != "" {
		pins, writable = append(pins, socket), append(writable, socket)
		env = append(env, identityd.AddrEnv+"=unix:"+socket)
	}

	proc, err := appcontainer.Start(appcontainer.Options{
		// The identity socket is shared by every agent: connecting is needed, deleting it is not.
		Pin: pins, DenyWrite: protect.ReadOnly, DenyRead: protect.Secrets,
		Name:     profileName,
		Dir:      o.profile.Workspace,
		Env:      env,
		Argv:     argv,
		Writable: writable,
		Readable: readable,
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
	})
	if err != nil {
		return err
	}
	defer proc.Close()

	var stopWatch = func() {}
	if o.localID == "" {
		data, err := startAgent(addr, o.definition, proc.PID(), identityd.Ask{RequestApproval: true})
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
		stopWatch = superviseAgent(addr, started.ID, proc.Kill)
	}
	if err := proc.Release(); err != nil {
		stopWatch()
		proc.Kill()
		return err
	}

	code, err := proc.Wait(0)
	stopWatch()
	if err != nil {
		return err
	}
	if code != 0 {
		// os.Exit skips the deferred calls.
		proc.Close()
		cleanup()
		os.RemoveAll(runDir)
		o.onEnd()
		os.Exit(code)
	}
	return nil
}
