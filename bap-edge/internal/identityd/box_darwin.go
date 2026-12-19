//go:build darwin

package identityd

import (
	"errors"
	"syscall"
)

// pgidBox groups a macOS agent instance by its process group ID (Setpgid: true) and parent walk.
type pgidBox struct {
	rootPID int
}

func newBox(pid int) (box, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	return &pgidBox{rootPID: pid}, nil
}

func (b *pgidBox) Contains(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid == b.rootPID {
		return true
	}
	return isDescendant(pid, b.rootPID)
}

func (b *pgidBox) Active() bool {
	if Alive(b.rootPID) {
		return true
	}
	err := syscall.Kill(-b.rootPID, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func (b *pgidBox) Close() {}
