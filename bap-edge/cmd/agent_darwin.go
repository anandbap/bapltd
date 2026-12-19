//go:build darwin

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"

	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/identityd"
	"bap-edge/internal/state"
)

func runBoxedAgent(o agentOptions) error {
	if o.confine || o.bapsh {
		return errors.New("--bapsh and --confine require Linux Landlock/mount overlays and are not yet supported on macOS")
	}
	sandboxExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return errors.New("sandbox-exec was not found. Nothing was run: BAP will not start the agent unsandboxed")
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

	// The box shares the host's network, so there is no relay inside it: the proxy listens on the host
	// and the profile names each loopback port that can be reached.
	runDir, err := os.MkdirTemp("", "bap-agent-") // 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(runDir)
	home, err := persistentAgentHome(o.definition, o.profile.Workspace, runDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	// This run's temporary folder and this agent's home: not the whole of /private/var/folders.
	o.profile.ExtraWrite = append(o.profile.ExtraWrite, runDir, home)
	o.profile.ReadOnly = append(o.profile.ReadOnly, programReadRoots(o.command[0])...)
	o.profile.UnixSockets = []string{svc.Socket}
	env := append(capability.EnvValues(o.profile), identityd.AddrEnv+"=unix:"+svc.Socket, "HOME="+home, "TMPDIR="+runDir)
	if len(o.profile.EgressAllow) > 0 {
		port, stop, err := egress.ServeTCP(egress.New(o.profile, effectLog(), "agent"))
		if err != nil {
			return fmt.Errorf("egress proxy: %w", err)
		}
		defer stop()
		o.profile.LoopbackPorts = append(o.profile.LoopbackPorts, port)
		env = append(env, egress.ProxyEnv(port)...)
	}
	if o.gateway != "" {
		_, p, err := net.SplitHostPort(o.gateway)
		if err != nil {
			return err
		}
		port, err := strconv.Atoi(p)
		if err != nil {
			return fmt.Errorf("gateway port: %w", err)
		}
		o.profile.LoopbackPorts = append(o.profile.LoopbackPorts, port)
		env = append(env, "BAP_GATEWAY_URL=http://"+o.gateway, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
	}

	prof, err := capability.SeatbeltProfile(o.profile)
	if err != nil {
		return err
	}

	child := exec.Command(sandboxExec, append([]string{"-p", prof}, o.command...)...)
	child.Dir = o.profile.Workspace
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = env

	held, err := identityd.StartHeldBox(child)
	if err != nil {
		return err
	}
	data, err = identityd.Do(addr, "/v1/start", map[string]any{"definition": o.definition, "pid": child.Process.Pid})
	if err != nil {
		held.Abort()
		return err
	}
	var started struct {
		ID string `json:"instance_id"`
	}
	if json.Unmarshal(data, &started) != nil || started.ID == "" {
		held.Abort()
		return errors.New("the identity service did not return the new agent's ID")
	}
	if usable, err := agentUsable(addr, started.ID); err != nil || !usable {
		held.Abort()
		if err == nil {
			err = errors.New("the agent was revoked before it started")
		}
		return fmt.Errorf("cannot watch for this agent being revoked: %w", err)
	}
	if err := held.Release(); err != nil {
		held.Abort()
		return err
	}

	stopWatch := superviseAgent(addr, started.ID, held.Kill)
	err = held.Wait()
	stopWatch()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.RemoveAll(runDir)
			code := ee.ExitCode()
			if code < 0 {
				code = 137
			}
			os.Exit(code)
		}
		return err
	}
	return nil
}
