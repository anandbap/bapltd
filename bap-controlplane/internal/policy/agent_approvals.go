package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"time"
)

// An agent is approved as a name and a fingerprint of its code together, so changed code is a new
// request. Asking is open to any enrolled workstation; only an admin decides.
type AgentApproval struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Program     string    `json:"program"`
	Host        string    `json:"host"`   // the workstation that asked first
	Status      string    `json:"status"` // pending | approved | blocked
	RequestedAt time.Time `json:"requested_at"`
	Until       time.Time `json:"until,omitempty"`
}

const (
	maxAgentApprovals  = 500
	maxAgentApprovalOn = 30 // days
)

var ErrAgentApproval = errors.New("invalid agent approval")

func agentApprovalID(name, fingerprint string) string {
	sum := sha256.Sum256([]byte(name + "\x00" + fingerprint))
	return "agent-" + hex.EncodeToString(sum[:8])
}

// AgentApproved reports whether an admin's approval of this name and fingerprint is in force.
func (s *Store) AgentApproved(name, fingerprint string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.agentApprovals[agentApprovalID(name, fingerprint)]
	return ok && fingerprint != "" && a.Status == "approved" && time.Now().Before(a.Until)
}

// AssignedAgent returns the name an admin approved for this code. A caller that states a name must
// have been approved under it; one that states none gets the only approved name.
func (s *Store) AssignedAgent(name, fingerprint string) (string, bool) {
	if name != "" {
		return name, s.AgentApproved(name, fingerprint)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	found := ""
	for _, a := range s.agentApprovals {
		if fingerprint != "" && a.Fingerprint == fingerprint && a.Status == "approved" && time.Now().Before(a.Until) {
			if found != "" {
				return "", false
			}
			found = a.Name
		}
	}
	return found, found != ""
}

// RequestAgentApproval records that a program wants an identity and returns the request.
func (s *Store) RequestAgentApproval(name, fingerprint, program, host string) (AgentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := agentApprovalID(name, fingerprint)
	a, ok := s.agentApprovals[id]
	expired := ok && a.Status == "approved" && !time.Now().Before(a.Until)
	if ok && !expired {
		return a, nil
	}
	if !ok && len(s.agentApprovals) >= maxAgentApprovals {
		return a, errors.New("too many agent approval requests")
	}
	if len(program) > 300 {
		program = program[len(program)-300:]
	}
	a = AgentApproval{ID: id, Name: name, Fingerprint: fingerprint, Program: program, Host: host, Status: "pending", RequestedAt: time.Now().UTC()}
	return a, s.putAgentApprovalLocked(a)
}

// DecideAgentApproval approves a request for some days, or blocks it. A name replaces the one the
// program asked under; a program that asked under none needs one to be approved.
func (s *Store) DecideAgentApproval(id, decision string, days int, name string) (AgentApproval, error) {
	if days == 0 {
		days = maxAgentApprovalOn
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agentApprovals[id]
	if !ok || (decision != "approve" && decision != "block") || days < 1 || days > maxAgentApprovalOn {
		return a, ErrAgentApproval
	}
	if decision == "approve" && name == "" && a.Name == "" {
		return a, ErrAgentApproval
	}
	a.Status, a.Until = "blocked", time.Time{}
	if decision == "approve" {
		a.Status, a.Until = "approved", time.Now().UTC().AddDate(0, 0, days)
	}
	if name == "" || name == a.Name {
		return a, s.putAgentApprovalLocked(a)
	}
	old := s.agentApprovals[id]
	a.ID, a.Name = agentApprovalID(name, a.Fingerprint), name
	delete(s.agentApprovals, id)
	if err := s.putAgentApprovalLocked(a); err != nil {
		s.agentApprovals[id] = old
		return old, err
	}
	return a, nil
}

func (s *Store) putAgentApprovalLocked(a AgentApproval) error {
	if s.agentApprovals == nil {
		s.agentApprovals = map[string]AgentApproval{}
	}
	previous, had := s.agentApprovals[a.ID]
	s.agentApprovals[a.ID] = a
	err := s.saveSettingsLocked()
	if err != nil {
		if had {
			s.agentApprovals[a.ID] = previous
		} else {
			delete(s.agentApprovals, a.ID)
		}
	}
	return err
}

// AgentApprovals lists every request, oldest first.
func (s *Store) AgentApprovals() []AgentApproval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []AgentApproval{}
	for _, a := range s.agentApprovals {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out
}
