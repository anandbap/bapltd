//go:build !windows && !linux && !darwin

package identityd

// No containment on this platform, and no caller binding either: the service refuses every caller.
func newBox(pid int) (box, error) { return nil, nil }
