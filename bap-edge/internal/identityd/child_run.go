package identityd

import (
	"errors"
	"fmt"
)

// A program an agent starts does not share the agent's identity. It gets its own, under the agent,
// once per process. It never does more than the agent may, and it is never handed the agent's key.

// childRun returns the instance that callerPID, a process inside parent, acts as.
func (s *Service) childRun(parent *Instance, callerPID int) (*Instance, error) {
	pid := callerPID
	// BAP's own client asks for whoever started it.
	for depth := 0; depth < 64 && isBAPClient(pid); depth++ {
		next, err := ParentOf(pid)
		if err != nil || next == pid || next <= 0 {
			return nil, errInherited
		}
		pid = next
	}
	if pid == parent.RootPID || boxAgent(parent.RootPID, pid) {
		return parent, nil
	}

	// One process gets one identity, however many requests it makes at once.
	s.childMu.Lock()
	defer s.childMu.Unlock()
	s.mu.Lock()
	// attribute first: it drops an instance whose process number now belongs to another process.
	found, err := s.attribute(pid)
	known, ok := s.byRoot[pid]
	s.mu.Unlock()
	if ok && known.descendsFrom(parent) {
		return known, nil
	}
	// The process must belong to the same instance as the one that asked.
	if err != nil || found != parent {
		return nil, errInherited
	}
	child, err := s.registerWith("", pid, parent, "", Ask{}, true)
	if err != nil {
		return nil, fmt.Errorf("this program could not get its own identity: %w", err)
	}
	if !sameProcess(pid, child.started) {
		return nil, errors.New("the caller is gone")
	}
	return child, nil
}
