//go:build !windows && !linux && !darwin

package identityd

import "os/exec"

// Held is a started agent process. This platform can neither hold nor contain it, and the service
// refuses every caller here.
type Held struct{ c *exec.Cmd }

// StartHeld starts c.
func StartHeld(c *exec.Cmd) (*Held, error) {
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &Held{c: c}, nil
}

// Release does nothing on this platform.
func (h *Held) Release() error { return nil }

// Abort ends the process.
func (h *Held) Abort() {
	_ = h.c.Process.Kill()
	_, _ = h.c.Process.Wait()
}

// Wait waits for the agent to end.
func (h *Held) Wait() error { return h.c.Wait() }
