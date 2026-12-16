//go:build linux

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/identityd"
	"bap-edge/internal/state"
)

func runBoxedAgent(o agentOptions) error {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return errors.New("bubblewrap is not installed (Ubuntu/Debian: sudo apt install bubblewrap). Nothing was run: BAP will not start the agent unsandboxed")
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

	box := capability.AgentBox{Profile: o.profile, Self: self, IdentitySocket: svc.Socket, GatewayAddr: o.gateway, Confine: o.confine}
	if o.gateway != "" {
		box.GatewaySocket = filepath.Join(runDir, "gateway.sock")
		stop, err := egress.ForwardTCP(box.GatewaySocket, o.gateway)
		if err != nil {
			return err
		}
		defer stop()
	}
	if len(o.profile.EgressAllow) > 0 {
		box.EgressSocket = filepath.Join(runDir, "egress.sock")
		stop, err := egress.ServeUnix(egress.New(o.profile, effectLog(), "agent"), box.EgressSocket)
		if err != nil {
			return err
		}
		defer stop()
	}
	var decider *shellDecider
	if o.bapsh {
		// Policy, grants and approval requests are this user's own, outside the box.
		if err := os.Setenv("BAP_WORKSPACE_ROOT", o.profile.Workspace); err != nil {
			return err
		}
		decider = newShellDecider(o.profile.Workspace, o.definition)
		box.ShellSocket = filepath.Join(runDir, "shell.sock")
		box.ShellPaths = systemShellPaths()
		stop, err := decider.serve(box.ShellSocket)
		if err != nil {
			return err
		}
		defer stop()
	}
	if o.confine {
		box.ProgramDir = filepath.Join(runDir, "bin")
		if err := writeProgramLinks(box.ProgramDir, o.command[0]); err != nil {
			return err
		}
	}
	args, err := box.BwrapArgs(o.command)
	if err != nil {
		return err
	}

	child := exec.Command(bwrap, args...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	// bwrap clears the environment for what runs inside it. This is only what bwrap itself starts with.
	child.Env = capability.EnvValues(o.profile)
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
	// Ask once before the agent runs: a kill switch that cannot work is found now, not when it is pressed.
	if usable, err := agentUsable(addr, started.ID); err != nil || !usable {
		held.Abort()
		if err == nil {
			err = errors.New("the agent was revoked before it started")
		}
		return fmt.Errorf("cannot watch for this agent being revoked: %w", err)
	}
	if decider != nil {
		decider.session.Store(started.ID)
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
			if code < 0 { // ended by a signal
				code = 137
			}
			os.Exit(code)
		}
		return err
	}
	return nil
}

// writeProgramLinks creates one link to bapedge per installed program, for a confined agent's PATH.
// Shells get none (they are bapsh already), and neither does the agent's own runtime.
func writeProgramLinks(dir, runtimeName string) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	skip := map[string]bool{"bapedge": true, filepath.Base(runtimeName): true}
	if found, err := exec.LookPath(runtimeName); err == nil {
		if real, err := filepath.EvalSymlinks(found); err == nil {
			skip[filepath.Base(real)] = true
		}
	}
	for _, from := range systemProgramDirs {
		entries, err := os.ReadDir(from)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || skip[name] || boxShellNames[name] {
				continue
			}
			if err := os.Symlink(capability.BoxEdge, filepath.Join(dir, name)); err != nil && !os.IsExist(err) {
				return err
			}
		}
	}
	return nil
}

// systemShellPaths returns the files to mount bapsh over. /bin is often a link to /usr/bin, and the box
// mounts both, so each shell is covered under both names, at the file its links lead to.
func systemShellPaths() []string {
	seen := map[string]bool{}
	var out []string
	for _, dir := range []string{"/usr/bin", "/bin"} {
		for name := range boxShellNames {
			p := filepath.Join(dir, name)
			real, err := filepath.EvalSymlinks(p)
			if err != nil {
				continue
			}
			dest := filepath.Join(dir, filepath.Base(real))
			if info, err := os.Lstat(dest); err != nil || !info.Mode().IsRegular() || seen[dest] {
				continue
			}
			seen[dest] = true
			out = append(out, dest)
		}
	}
	return out
}

func agentUsable(addr, id string) (bool, error) {
	data, err := identityd.Do(addr, "/v1/status", map[string]string{"instance_id": id})
	if err != nil {
		return false, err
	}
	var out struct {
		Usable bool `json:"usable"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return false, err
	}
	return out.Usable, nil
}
