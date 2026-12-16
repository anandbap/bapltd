//go:build linux

package identityd

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// subreaperBox groups an instance's processes as the descendants of the process that launched its
// root. That process is a child subreaper (see StartHeld), so a descendant that orphans itself is
// re-parented to it and stays a descendant. The launcher is identified by PID and start time, so a
// later process that is given the same PID is not mistaken for it.
type subreaperBox struct {
	launcher int
	started  string
}

func newBox(pid int) (box, error) {
	launcher, err := ParentOf(pid)
	if err != nil {
		return nil, fmt.Errorf("find the launcher of process %d: %w", pid, err)
	}
	if launcher <= 1 {
		return nil, fmt.Errorf("process %d has no launcher to track it", pid)
	}
	started, err := startTime(launcher)
	if err != nil {
		return nil, err
	}
	return &subreaperBox{launcher: launcher, started: started}, nil
}

func (b *subreaperBox) Contains(pid int) bool {
	return b.Active() && pid != b.launcher && isDescendant(pid, b.launcher)
}

func (b *subreaperBox) Active() bool {
	now, err := startTime(b.launcher)
	return err == nil && now == b.started
}

func (b *subreaperBox) Close() {}

// startTime is field 22 of /proc/<pid>/stat. The command name in field 2 may contain spaces, so
// fields are counted from its closing parenthesis.
func startTime(pid int) (string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", errors.New("unreadable stat")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return "", errors.New("unreadable stat")
	}
	return f[19], nil
}
