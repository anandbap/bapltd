//go:build windows

package identityd

import (
	"fmt"
	"os/exec"
	"syscall"
)

var procNtResumeProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")

// StartHeld starts c without letting it run any code. An agent must be registered, and so be in its
// job object, before it can start processes of its own: anything it started earlier would stay
// outside the job. Call Release once the instance is registered, or kill the process.
func StartHeld(c *exec.Cmd) (*Held, error) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.CreationFlags |= 0x00000004 // CREATE_SUSPENDED
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &Held{c: c}, nil
}

// Held is an agent process that has been created and has not run yet.
type Held struct{ c *exec.Cmd }

// Abort ends a process that was never released.
func (h *Held) Abort() {
	_ = h.c.Process.Kill()
	_, _ = h.c.Process.Wait()
}

// Wait waits for the agent to end.
func (h *Held) Wait() error { return h.c.Wait() }

// Release lets the agent run.
func (h *Held) Release() error { return release(h.c.Process.Pid) }

func release(pid int) error {
	h, err := syscall.OpenProcess(0x0800, false, uint32(pid)) // PROCESS_SUSPEND_RESUME
	if err != nil {
		return fmt.Errorf("open process %d to start it: %w", pid, err)
	}
	defer syscall.CloseHandle(h)
	if status, _, _ := procNtResumeProcess.Call(uintptr(h)); status != 0 {
		return fmt.Errorf("start process %d: NTSTATUS 0x%x", pid, status)
	}
	return nil
}
