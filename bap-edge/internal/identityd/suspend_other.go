//go:build !windows

package identityd

import "os/exec"

// StartHeld starts c. Only Windows has a containment that the process must wait for.
func StartHeld(c *exec.Cmd) error { return c.Start() }

// Release does nothing on this platform.
func Release(pid int) error { return nil }
