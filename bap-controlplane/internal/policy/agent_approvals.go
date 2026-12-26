package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

// A role is created by an admin before anything can ask for it. Its name is the agent_type that grant
// rules give permissions to, and its trust conditions say who may assume it. Both conditions are
// checked by the control plane itself.
type AgentRole struct {
	Name         string   `json:"name"`
	Workstations []string `json:"workstations,omitempty"` // empty: any enrolled workstation
	ParentRole   string   `json:"parent_role,omitempty"`  // only a subagent of this role may assume it
	// Until is when the role stops trusting anybody. A role without one is expired.
	Until time.Time `json:"until,omitempty"`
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
	// RequestedAs is the name the program asks under, which an admin may have answered with another role.
	RequestedAs string `json:"requested_as,omitempty"`
	LocalID     string `json:"local_id,omitempty"` // the uncertified ID the program ran under meanwhile
	// Replaces is an approved or blocked record for an earlier version of the same file.
	Replaces string `json:"replaces,omitempty"`
	// Env names the variables, beyond what every program needs, that the agent may be given.
	Env []string `json:"env,omitempty"`
	// Runtimes are the interpreter builds approved with a script. An interpreter listed by any live
	// approval runs every approved script; alone it gives no identity.
	Runtimes []string `json:"runtimes,omitempty"`
}

// asked reports whether this record answers a program asking under name.
func (a AgentApproval) asked(name string) bool { return a.Name == name || a.RequestedAs == name }

// lists reports whether this record was made for a launch like c.
func (a AgentApproval) lists(c RoleCaller) bool {
	if c.Runtime == "" {
		return len(a.Runtimes) == 0 && a.namesAll(c.Env)
	}
	return slices.Contains(a.Runtimes, c.Runtime) && a.namesAll(c.Env)
}

func (a AgentApproval) namesAll(env []string) bool {
	return !slices.ContainsFunc(env, func(name string) bool { return !slices.Contains(a.Env, name) })
}

func (a AgentApproval) live() bool { return a.Status == "approved" && time.Now().Before(a.Until) }

// fitsLocked reports whether an approval of this code covers how it was launched. A program has no
// interpreter. A script needs one that some live approval lists, not necessarily this one.
func (s *Store) fitsLocked(a AgentApproval, c RoleCaller) bool {
	if !a.namesAll(c.Env) {
		return false
	}
	if c.Runtime == "" {
		return len(a.Runtimes) == 0
	}
	for _, other := range s.agentApprovals {
		if other.live() && slices.Contains(other.Runtimes, c.Runtime) {
			return true
		}
	}
	return false
}

// Uncovered reports that this code has a live approval, but none for how it was launched.
func (s *Store) Uncovered(c RoleCaller) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	approved := false
	for _, a := range s.agentApprovals {
		if a.live() && a.Fingerprint == c.Fingerprint && (c.Name == "" || a.asked(c.Name)) {
			if s.fitsLocked(a, c) {
				return false
			}
			approved = true
		}
	}
	return approved
}

// DismissAgentRequest drops a waiting request. Unlike a block it leaves approvals of the file alone.
func (s *Store) DismissAgentRequest(id string) (AgentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agentApprovals[id]
	if !ok || a.Status != "pending" {
		return a, ErrAgentApproval
	}
	delete(s.agentApprovals, id)
	err := s.saveSettingsLocked()
	if err != nil {
		s.agentApprovals[id] = a
	}
	return a, err
}

// RoleCaller is what is known about a process asking for a role. Name is the role it asks for, or "".
type RoleCaller struct {
	Name, Fingerprint, Host, ParentRole string
	LocalID                             string
	Runtime                             string   // a script's interpreter; empty for a program
	Env                                 []string // variables the agent has beyond the base list
}

func (r AgentRole) trusts(c RoleCaller) bool {
	return time.Now().Before(r.Until) &&
		(len(r.Workstations) == 0 || slices.Contains(r.Workstations, c.Host)) &&
		(r.ParentRole == "" || r.ParentRole == c.ParentRole)
}

const (
	maxAgentApprovals = 5000
	maxPendingPerHost = 20
)

// The decisions a program that asks can be told. Everything that grants access expires.
const (
	DecisionApproved = "approved"
	DecisionBlocked  = "blocked"
	DecisionPending  = "pending"
	DecisionUnknown  = "unknown"
)

// ValidMonths reports whether access may be given for this long.
func ValidMonths(months int) bool { return slices.Contains([]int{1, 3, 6, 9, 12}, months) }

var (
	ErrAgentApproval = errors.New("invalid agent approval")
	ErrNoAgentRole   = errors.New("there is no role of that name: an admin creates it first")
)

// PutAgentRole creates a role or replaces its conditions. One given no expiry gets 12 months.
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
	if r.Until.IsZero() {
		r.Until = time.Now().UTC().AddDate(0, 12, 0)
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
		if !ok || !role.trusts(c) || a.Fingerprint != c.Fingerprint || (c.Name != "" && !a.asked(c.Name)) {
			continue
		}
		switch {
		case a.Status == "blocked":
			blocked[a.Name] = true
		case a.live() && s.fitsLocked(a, c):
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

// AgentDecision says how a caller that may not have an identity stands, without recording anything.
func (s *Store) AgentDecision(c RoleCaller) (decision, requestID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	decision = DecisionUnknown
	for _, a := range s.agentApprovals {
		if a.Fingerprint != c.Fingerprint || (c.Name != "" && !a.asked(c.Name)) {
			continue
		}
		switch {
		case a.Status == "blocked":
			return DecisionBlocked, a.ID
		// Also an approval whose role does not trust this caller now: an admin has to act, not the user.
		case a.Status == "pending" && a.lists(c), a.live() && s.fitsLocked(a, c):
			decision, requestID = DecisionPending, a.ID
		}
	}
	return decision, requestID
}

// RequestAgentApproval records that a program wants to be approved and returns the request. No role
// has to exist yet: the admin creates or picks one when approving.
func (s *Store) RequestAgentApproval(c RoleCaller, program string) (AgentApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	waiting := 0
	for _, a := range s.agentApprovals {
		if a.Status == "pending" && a.Host == c.Host {
			waiting++
		}
	}
	for _, a := range s.agentApprovals {
		if a.asked(c.Name) && a.Fingerprint == c.Fingerprint && a.Status == "blocked" {
			return a, nil
		}
	}
	for _, a := range s.agentApprovals {
		if !a.asked(c.Name) || a.Fingerprint != c.Fingerprint {
			continue
		}
		if a.lists(c) {
			if a.Status == "approved" && !a.live() {
				a.Status, a.Until, a.RequestedAt, a.LocalID = "pending", time.Time{}, time.Now().UTC(), c.LocalID
				return a, s.putAgentApprovalLocked(a)
			}
			return a, nil
		}
		if a.live() && s.fitsLocked(a, c) {
			return a, nil
		}
	}
	if waiting >= maxPendingPerHost || len(s.agentApprovals) >= maxAgentApprovals {
		return AgentApproval{}, errors.New("too many agent approval requests are waiting")
	}
	if len(program) > 300 {
		program = program[len(program)-300:]
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return AgentApproval{}, err
	}
	a := AgentApproval{ID: "agent-" + hex.EncodeToString(id), Name: c.Name, RequestedAs: c.Name, Fingerprint: c.Fingerprint,
		Program: program, Host: c.Host, LocalID: c.LocalID, Status: "pending", RequestedAt: time.Now().UTC(), Env: c.Env}
	if c.Runtime != "" {
		a.Runtimes = []string{c.Runtime}
	}
	if old, ok := s.previousLocked(c, program); ok {
		a.Replaces = old.ID
	}
	return a, s.putAgentApprovalLocked(a)
}

// DecideAgentApproval approves a request for some months (1 when not said), or blocks it. A name
// replaces the role the program is approved for; a program that asked under none needs one. createRole
// creates that role, or renews an expired one, for the same length.
func (s *Store) DecideAgentApproval(id, decision string, months int, name string, createRole bool) (AgentApproval, error) {
	if months == 0 {
		months = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agentApprovals[id]
	if !ok || (decision != "approve" && decision != "block") || !ValidMonths(months) {
		return a, ErrAgentApproval
	}
	if name != "" {
		a.Name = name
	}
	a.Status, a.Until = "blocked", time.Time{}
	if decision == "approve" {
		until := time.Now().UTC().AddDate(0, months, 0)
		role, exists := s.agentRoles[a.Name]
		if createRole && a.Name != "" && !time.Now().Before(role.Until) {
			role.Name, role.Until = a.Name, until
			next := maps.Clone(s.agentRoles)
			if next == nil {
				next = map[string]AgentRole{}
			}
			next[a.Name] = role
			previous := s.agentRoles
			s.agentRoles = next
			a.Status, a.Until = "approved", until
			// Saving the approval saves the role with it.
			err := s.putAgentApprovalLocked(a)
			if err != nil {
				s.agentRoles = previous
			}
			return a, err
		}
		if !exists {
			return a, ErrNoAgentRole
		}
		a.Status, a.Until = "approved", until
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

// fileName is the last part of a path reported by a workstation, whichever system it runs.
func fileName(program string) string {
	return strings.ToLower(program[strings.LastIndexAny(program, `/\`)+1:])
}

// previousLocked finds a decided record for a file of the same name and role with other content: a
// blocked one before an approved one, then the newest. The path comes from the workstation: it labels
// a request for the admin and never grants anything.
func (s *Store) previousLocked(c RoleCaller, program string) (AgentApproval, bool) {
	var best AgentApproval
	for _, a := range s.agentApprovals {
		if a.Fingerprint == c.Fingerprint || (a.Status != "approved" && a.Status != "blocked") ||
			fileName(a.Program) != fileName(program) || (c.Name != "" && !a.asked(c.Name)) {
			continue
		}
		if best.ID == "" || (a.Status == "blocked" && best.Status != "blocked") ||
			(a.Status == best.Status && a.RequestedAt.After(best.RequestedAt)) {
			best = a
		}
	}
	return best, best.ID != ""
}

// PreviousVersion reports whether this program changed since an admin decided about it.
func (s *Store) PreviousVersion(c RoleCaller, program string) (AgentApproval, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.previousLocked(c, program)
}
