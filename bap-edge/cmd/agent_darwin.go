//go:build darwin

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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

	self, err := os.Executable()
	if err != nil {
		return err
	}
	runDir, err := os.MkdirTemp("", "bap-agent-") // 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(runDir)

	var shimArgs []string
	var allowedSockets []string
	allowedSockets = append(allowedSockets, svc.Socket)

	if len(o.profile.EgressAllow) > 0 {
		egressSock := filepath.Join(runDir, "egress.sock")
		stop, err := egress.ServeUnix(egress.New(o.profile, effectLog(), "agent"), egressSock)
		if err != nil {
			return fmt.Errorf("egress proxy: %w", err)
		}
		defer stop()
		shimArgs = append(shimArgs, "--socket", egressSock)
		allowedSockets = append(allowedSockets, egressSock)
	}
	if o.gateway != "" {
		gwSock := filepath.Join(runDir, "gateway.sock")
		stop, err := egress.ForwardTCP(gwSock, o.gateway)
		if err != nil {
			return fmt.Errorf("gateway forwarder: %w", err)
		}
		defer stop()
		shimArgs = append(shimArgs, "--gateway-socket", gwSock)
		allowedSockets = append(allowedSockets, gwSock)
	}

	prof, err := capability.SeatbeltProfile(o.profile)
	if err != nil {
		return err
	}
	var extra strings.Builder
	extra.WriteString(prof)
	// Allow connecting to the exact Unix domain sockets for identityd, gateway, and egress proxy.
	for _, s := range allowedSockets {
		extra.WriteString(fmt.Sprintf("\n(allow network-outbound (remote unix-socket (literal %q)))\n", s))
	}
	// Allow __shim's ephemeral loopback relays inside the sandbox (127.0.0.1:0).
	if len(shimArgs) > 0 {
		extra.WriteString("(allow network-bind (local ip \"localhost:*\"))\n")
		extra.WriteString("(allow network-inbound (local ip \"localhost:*\"))\n")
		extra.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	}

	argv := o.command
	if len(shimArgs) > 0 {
		argv = append(append([]string{self, "__shim"}, shimArgs...), "--")
		argv = append(argv, o.command...)
	}

	full := append([]string{"-p", extra.String()}, argv...)
	child := exec.Command(sandboxExec, full...)
	child.Dir = o.profile.Workspace
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = append(capability.EnvValues(o.profile), identityd.AddrEnv+"=unix:"+svc.Socket)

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
				held.Kill()
				return
			default:
				warned = false
			}
		}
	}()

	err = held.Wait()
	close(done)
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
