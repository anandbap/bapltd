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
func StartHeld(c *exec.Cmd) error {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.CreationFlags |= 0x00000004 // CREATE_SUSPENDED
	return c.Start()
}

// Release lets a process started by StartHeld run.
func Release(pid int) error {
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
