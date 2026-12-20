package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"time"
)

// An entry is a role an admin owns: a name, whose grant rules are its permissions, and the trust
// conditions saying who may assume it. The code fingerprint is always one of them, so changed code is a
// new request. Asking is open to any enrolled workstation; only an admin decides. Several entries may
// share a name, one for each thing trusted to assume it.
type AgentApproval struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Program     string    `json:"program"`
	Host        string    `json:"host"`   // the workstation that asked first
	Status      string    `json:"status"` // pending | approved | blocked
	RequestedAt time.Time `json:"requested_at"`
	Until       time.Time `json:"until,omitempty"`
	// Optional trust conditions, both checked by the control plane itself.
	OnlyHost   string `json:"only_host,omitempty"`   // the one workstation that may assume the role
	ParentRole string `json:"parent_role,omitempty"` // only a subagent of this role may assume it
}

// RoleCaller is what is known about a process asking for a role. Name is the role it asks for, or "".
type RoleCaller struct {
	Name, Fingerprint, Host, ParentRole string
}

// RoleTrust changes an entry's optional conditions. Nil keeps a condition; "" removes it.
type RoleTrust struct {
	OnlyHost, ParentRole *string
}

func (a AgentApproval) trusts(c RoleCaller) bool {
	return a.Fingerprint == c.Fingerprint &&
		(a.OnlyHost == "" || a.OnlyHost == c.Host) &&
		(a.ParentRole == "" || a.ParentRole == c.ParentRole)
}

const (
	maxAgentApprovals  = 500
	maxAgentApprovalOn = 30 // days
)

var ErrAgentApproval = errors.New("invalid agent approval")

// AssumableRole returns the one role this caller may assume: the one it names, or, when it names none,
// the only one that trusts it. A block wins over an approval of the same name.
func (s *Store) AssumableRole(c RoleCaller) (string, bool) {
	if c.Fingerprint == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	approved, blocked := map[string]bool{}, map[string]bool{}
	for _, a := range s.agentApprovals {
		if !a.trusts(c) || (c.Name != "" && a.Name != c.Name) {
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

// RequestAgentApproval records that a program wants a role and returns the request.
func (s *Store) RequestAgentApproval(c RoleCaller, program string) (AgentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The entry that already answers for this caller: a block first, then a live approval or a pending
	// request, then an expired approval, which is asked for again.
	rank := func(a AgentApproval) int {
		switch {
		case a.Status == "blocked":
			return 3
		case a.Status == "pending" || time.Now().Before(a.Until):
			return 2
		}
		return 1
	}
	var a AgentApproval
	found := 0
	for _, e := range s.agentApprovals {
		if e.Name == c.Name && e.trusts(c) && rank(e) > found {
			a, found = e, rank(e)
		}
	}
	switch {
	case found > 1:
		return a, nil
	case found == 1:
		a.Status, a.Until, a.RequestedAt = "pending", time.Time{}, time.Now().UTC()
		return a, s.putAgentApprovalLocked(a)
	case len(s.agentApprovals) >= maxAgentApprovals:
		return a, errors.New("too many agent approval requests")
	}
	if len(program) > 300 {
		program = program[len(program)-300:]
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return a, err
	}
	a = AgentApproval{ID: "agent-" + hex.EncodeToString(id), Name: c.Name, Fingerprint: c.Fingerprint,
		Program: program, Host: c.Host, Status: "pending", RequestedAt: time.Now().UTC()}
	return a, s.putAgentApprovalLocked(a)
}

// DecideAgentApproval approves a request for some days, or blocks it. A name replaces the one the
// program asked under; a program that asked under none needs one to be approved.
func (s *Store) DecideAgentApproval(id, decision string, days int, name string, trust ...RoleTrust) (AgentApproval, error) {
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
	if decision == "approve" && a.Name == "" {
		return a, ErrAgentApproval
	}
	for _, t := range trust {
		if t.OnlyHost != nil {
			a.OnlyHost = *t.OnlyHost
		}
		if t.ParentRole != nil {
			a.ParentRole = *t.ParentRole
		}
	}
	a.Status, a.Until = "blocked", time.Time{}
	if decision == "approve" {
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
