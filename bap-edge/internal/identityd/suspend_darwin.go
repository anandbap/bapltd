//go:build darwin

package identityd

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const heldEnv = "BAP_IDENTITY_HELD"

func init() {
	if os.Getenv(heldEnv) == "1" {
		runHeld()
	}
}

func runHeld() {
	gate := os.NewFile(3, "bap-release")
	var b [1]byte
	if n, _ := gate.Read(b[:]); n != 1 || b[0] != 'g' || len(os.Args) < 3 {
		os.Exit(126)
	}
	_ = gate.Close()
	_ = os.Unsetenv(heldEnv)
	err := syscall.Exec(os.Args[1], os.Args[2:], os.Environ())
	fmt.Fprintf(os.Stderr, "bap: start %s: %v\n", os.Args[1], err)
	os.Exit(127)
}

// Held is a macOS agent process that has been created in its own process group and has not yet exec'd.
type Held struct {
	c    *exec.Cmd
	gate *os.File
}

// StartHeld starts c held on a gate pipe in its own process group so identity registration happens
// before the agent executes, and Kill() terminates the entire process group.
func StartHeld(c *exec.Cmd) (*Held, error) {
	if c.Err != nil {
		return nil, c.Err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	origPath := c.Path
	origArgs := c.Args
	if len(origArgs) == 0 {
		origArgs = []string{origPath}
	}
	c.Path = exe
	c.Args = append([]string{exe, origPath}, origArgs...)
	c.ExtraFiles = append(c.ExtraFiles, r)
	env := c.Env
	if len(env) == 0 {
		env = os.Environ()
	}
	c.Env = append(append([]string(nil), env...), heldEnv+"=1")
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Setpgid = true
	if err := c.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		return nil, err
	}
	_ = r.Close()
	return &Held{c: c, gate: w}, nil
}

// StartHeldBox is StartHeld for a Seatbelt-boxed agent command.
func StartHeldBox(c *exec.Cmd) (*Held, error) { return StartHeld(c) }

// Release unblocks the held process so it execs the real command.
func (h *Held) Release() error {
	if h.gate == nil {
		return nil
	}
	_, err := h.gate.Write([]byte{'g'})
	cerr := h.gate.Close()
	h.gate = nil
	if err != nil {
		return err
	}
	return cerr
}

// Abort terminates a held process before it executes.
func (h *Held) Abort() {
	if h.gate != nil {
		_ = h.gate.Close()
		h.gate = nil
	}
	h.Kill()
	if h.c != nil && h.c.Process != nil {
		_ = h.c.Wait()
	}
}

// Kill terminates the agent and every process in its process group.
func (h *Held) Kill() {
	if h.c != nil && h.c.Process != nil {
		_ = syscall.Kill(-h.c.Process.Pid, syscall.SIGKILL)
		_ = h.c.Process.Kill()
	}
}

// Wait waits for the root process to exit and terminates any surviving processes in its group.
func (h *Held) Wait() error {
	if h.c == nil {
		return nil
	}
	err := h.c.Wait()
	if h.c.Process != nil {
		_ = syscall.Kill(-h.c.Process.Pid, syscall.SIGKILL)
	}
	return err
}
