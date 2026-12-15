//go:build !windows

package identityd

// No containment yet on this platform: a process that detaches from its parent is not recognized as
// part of its instance.
func newBox(pid int) (box, error) { return nil, nil }
