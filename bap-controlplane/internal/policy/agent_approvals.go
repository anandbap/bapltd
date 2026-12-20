package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sort"
	"time"
)

// A role is created by an admin before anything can ask for it. Its name is the agent_type that grant
// rules give permissions to, and its trust conditions say who may assume it. Both conditions are
// checked by the control plane itself.
type AgentRole struct {
	Name         string   `json:"name"`
	Workstations []string `json:"workstations,omitempty"` // empty: any enrolled workstation
	ParentRole   string   `json:"parent_role,omitempty"`  // only a subagent of this role may assume it
}

// An approval says one piece of code may use one role. Changed code is a new request.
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

// RoleCaller is what is known about a process asking for a role. Name is the role it asks for, or "".
type RoleCaller struct {
	Name, Fingerprint, Host, ParentRole string
}

func (r AgentRole) trusts(c RoleCaller) bool {
	return (len(r.Workstations) == 0 || slices.Contains(r.Workstations, c.Host)) &&
		(r.ParentRole == "" || r.ParentRole == c.ParentRole)
}

const (
	maxAgentApprovals  = 500
	maxAgentApprovalOn = 30 // days
)

var (
	ErrAgentApproval = errors.New("invalid agent approval")
	ErrNoAgentRole   = errors.New("no role of that name lets this caller ask: an admin creates the role first")
)

// PutAgentRole creates a role or replaces its conditions.
func (s *Store) PutAgentRole(r AgentRole) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Name == "" || r.Name == r.ParentRole {
		return ErrAgentApproval
	}
	old := s.agentRoles
	next := maps.Clone(old)
	if next == nil {
		next = map[string]AgentRole{}
	}
	next[r.Name] = r
	s.agentRoles = next
	err := s.saveSettingsLocked()
	if err != nil {
		s.agentRoles = old
	}
	return err
}

// DeleteAgentRole removes a role and its approvals, so creating it again revives none of them.
func (s *Store) DeleteAgentRole(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agentRoles[name]; !ok {
		return ErrAgentApproval
	}
	oldRoles, oldApprovals := s.agentRoles, s.agentApprovals
	s.agentRoles, s.agentApprovals = maps.Clone(oldRoles), maps.Clone(oldApprovals)
	delete(s.agentRoles, name)
	maps.DeleteFunc(s.agentApprovals, func(_ string, a AgentApproval) bool { return a.Name == name })
	err := s.saveSettingsLocked()
	if err != nil {
		s.agentRoles, s.agentApprovals = oldRoles, oldApprovals
	}
	return err
}

// AgentRoles lists the roles by name.
func (s *Store) AgentRoles() []AgentRole {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []AgentRole{}
	for _, r := range s.agentRoles {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// AssumableRole returns the one role this caller may assume: the one it names, or, when it names none,
// the only one that trusts it and approves its code. A block wins over an approval of the same name.
func (s *Store) AssumableRole(c RoleCaller) (string, bool) {
	if c.Fingerprint == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	approved, blocked := map[string]bool{}, map[string]bool{}
	for _, a := range s.agentApprovals {
		role, ok := s.agentRoles[a.Name]
		if !ok || !role.trusts(c) || a.Fingerprint != c.Fingerprint || (c.Name != "" && a.Name != c.Name) {
			continue
		}
		switch {
		case a.Status == "blocked":
			blocked[a.Name] = true
		case a.Status == "approved" && time.Now().Before(a.Until):
			approved[a.Name] = true
		}
	}
	found := ""
	for name := range approved {
		if blocked[name] {
			continue
		}
		if found != "" {
			return "", false
		}
		found = name
	}
	return found, found != ""
}

// RequestAgentApproval records that a program wants a role and returns the request. Nothing is recorded
// unless a role the admin made already trusts this caller.
func (s *Store) RequestAgentApproval(c RoleCaller, program string) (AgentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	open := false
	for name, role := range s.agentRoles {
		if (c.Name == "" || c.Name == name) && role.trusts(c) {
			open = true
		}
	}
	if !open {
		return AgentApproval{}, ErrNoAgentRole
	}
	for _, a := range s.agentApprovals {
		if a.Name != c.Name || a.Fingerprint != c.Fingerprint {
			continue
		}
		if a.Status == "approved" && !time.Now().Before(a.Until) {
			a.Status, a.Until, a.RequestedAt = "pending", time.Time{}, time.Now().UTC()
			return a, s.putAgentApprovalLocked(a)
		}
		return a, nil
	}
	if len(s.agentApprovals) >= maxAgentApprovals {
		return AgentApproval{}, errors.New("too many agent approval requests")
	}
	if len(program) > 300 {
		program = program[len(program)-300:]
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return AgentApproval{}, err
	}
	a := AgentApproval{ID: "agent-" + hex.EncodeToString(id), Name: c.Name, Fingerprint: c.Fingerprint,
		Program: program, Host: c.Host, Status: "pending", RequestedAt: time.Now().UTC()}
	return a, s.putAgentApprovalLocked(a)
}

// DecideAgentApproval approves a request for some days, or blocks it. A name replaces the one the
// program asked under; a program that asked under none needs one. Only an existing role can be approved.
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
	if name != "" {
		a.Name = name
	}
	a.Status, a.Until = "blocked", time.Time{}
	if decision == "approve" {
		if _, ok := s.agentRoles[a.Name]; !ok {
			return a, ErrNoAgentRole
		}
		a.Status, a.Until = "approved", time.Now().UTC().AddDate(0, 0, days)
	}
	return a, s.putAgentApprovalLocked(a)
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
