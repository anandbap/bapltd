// Package access keeps time-limited, approved exceptions to the grant rules: one agent instance, one
// action and one resource, until a set time.
package access

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	Pending = "pending"
	Active  = "active"
	Denied  = "denied"
	Revoked = "revoked"
	Expired = "expired"
)

const (
	DefaultMinutes = 60
	MaxMinutes     = 8 * 60
	MaxPurpose     = 500

	pendingLifetime = 24 * time.Hour
	retention       = 24 * time.Hour // the audit log is the lasting record
	maxPending      = 5
)

var (
	ErrInvalid    = errors.New("an access request needs one exact action and resource, a purpose of at most 500 characters and 1 to 480 minutes")
	ErrTooMany    = errors.New("this agent already has the most access requests that may wait at once")
	ErrNotFound   = errors.New("access request not found")
	ErrNotPending = errors.New("access request is not waiting for a decision")
	ErrEnded      = errors.New("access has already ended")
	ErrLonger     = errors.New("an approver may shorten the time, not lengthen it")
)

// Request is one access waiting for, or holding, a decision.
type Request struct {
	ID          string    `json:"id"`
	InstanceID  string    `json:"instance_id"`
	Requester   string    `json:"requester,omitempty"` // the person on the host's record
	Action      string    `json:"action"`
	Resource    string    `json:"resource"`
	Purpose     string    `json:"purpose"` // written by the agent: untrusted text
	Minutes     int       `json:"minutes"`
	Status      string    `json:"status"`
	RequestedAt time.Time `json:"requested_at"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	RevokedBy   string    `json:"revoked_by,omitempty"`
	// Until ends an active access.
	Until time.Time `json:"until,omitzero"`
	// Program names the code, host and person that asked, so a later run of the same program can
	// pick the request up. Empty means it never moves.
	Program string `json:"program_key,omitempty"`
	// Carry marks an access approved after its agent had exited: the next run of Program takes it.
	Carry bool `json:"carry,omitempty"`
}

// Store keeps the requests. All methods return copies.
type Store struct {
	mu       sync.Mutex
	requests map[string]*Request
	now      func() time.Time
}

func NewStore() *Store {
	return &Store{requests: map[string]*Request{}, now: func() time.Time { return time.Now().UTC() }}
}

func current(r *Request, now time.Time) Request {
	c := *r
	if (c.Status == Pending && now.Sub(c.RequestedAt) >= pendingLifetime) || (c.Status == Active && !now.Before(c.Until)) {
		c.Status = Expired
	}
	return c
}

func exact(v string) bool { return strings.TrimSpace(v) != "" && !strings.Contains(v, "*") }

// Open files a request, or returns the one already waiting or active for the same operation.
func (s *Store) Open(in Request) (Request, error) {
	if in.Minutes == 0 {
		in.Minutes = DefaultMinutes
	}
	purpose := strings.TrimSpace(in.Purpose)
	if in.InstanceID == "" || !exact(in.Action) || !exact(in.Resource) || purpose == "" || len(purpose) > MaxPurpose ||
		in.Minutes < 1 || in.Minutes > MaxMinutes {
		return Request{}, ErrInvalid
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return Request{}, fmt.Errorf("access request ID: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	pending := 0
	for id, r := range s.requests {
		last := r.RequestedAt
		if r.Until.After(last) {
			last = r.Until
		}
		if now.Sub(last) > pendingLifetime+retention {
			delete(s.requests, id)
			continue
		}
		c := current(r, now)
		if c.InstanceID != in.InstanceID || (c.Status != Pending && c.Status != Active) {
			continue
		}
		if c.Action == in.Action && c.Resource == in.Resource {
			return c, nil
		}
		if c.Status == Pending {
			pending++
		}
	}
	if pending >= maxPending {
		return Request{}, ErrTooMany
	}
	r := &Request{ID: "ar-" + hex.EncodeToString(random), InstanceID: in.InstanceID, Requester: in.Requester, Action: in.Action,
		Resource: in.Resource, Purpose: purpose, Minutes: in.Minutes, Status: Pending, RequestedAt: now, Program: in.Program}
	s.requests[r.ID] = r
	return *r, nil
}

// Adopt moves a request left by an exited run of the same program to instanceID: one still waiting,
// or one approved after that run ended. It moves once, and keeps the time it was given.
func (s *Store) Adopt(program, instanceID, action, resource string, exited func(string) bool) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, r := range s.requests {
		c := current(r, now)
		if program == "" || c.Program != program || c.Action != action || c.Resource != resource ||
			!(c.Status == Pending || c.Status == Active && c.Carry) || c.InstanceID == instanceID || !exited(c.InstanceID) {
			continue
		}
		r.InstanceID, r.Carry = instanceID, false
		return current(r, now), true
	}
	return Request{}, false
}

// Carry keeps an active access for the next run of its program.
func (s *Store) Carry(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.requests[id]; ok && r.Status == Active && r.Program != "" {
		r.Carry = true
	}
}

// Decide records an approver's answer. Zero minutes means as long as was asked.
func (s *Store) Decide(id string, approve bool, approver string, minutes int) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	r, ok := s.requests[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	if current(r, now).Status != Pending || approver == "" {
		return Request{}, ErrNotPending
	}
	if minutes == 0 {
		minutes = r.Minutes
	}
	if minutes < 1 || minutes > r.Minutes {
		return Request{}, ErrLonger
	}
	r.Status, r.DecidedBy = Denied, approver
	if approve {
		r.Status, r.Until = Active, now.Add(time.Duration(minutes)*time.Minute)
	}
	return *r, nil
}

// Revoke ends a waiting or active access.
func (s *Store) Revoke(id, by string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	if c := current(r, s.now()); c.Status != Pending && c.Status != Active {
		return Request{}, ErrEnded
	}
	r.Status, r.RevokedBy = Revoked, by
	return *r, nil
}

// Get returns one request as it stands now.
func (s *Store) Get(id string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	return current(r, s.now()), nil
}

// Held returns the longest-lasting active access any of these instances holds for the operation.
func (s *Store) Held(instanceIDs []string, action, resource string) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var best Request
	for _, r := range s.requests {
		if c := current(r, now); c.Status == Active && c.Action == action && c.Resource == resource && c.Until.After(best.Until) {
			for _, id := range instanceIDs {
				if c.InstanceID == id {
					best = c
				}
			}
		}
	}
	return best, best.ID != ""
}

// List returns the requests, newest first.
func (s *Store) List() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := []Request{}
	for _, r := range s.requests {
		out = append(out, current(r, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.After(out[j].RequestedAt) })
	return out
}

type checkpointState struct {
	Requests map[string]*Request
}

// MarshalCheckpoint and RestoreCheckpoint carry the requests across a control-plane restart.
func (s *Store) MarshalCheckpoint() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(checkpointState{Requests: s.requests})
}

func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Requests == nil {
		return fmt.Errorf("invalid access checkpoint: missing Requests")
	}
	for id, r := range state.Requests {
		if r == nil || r.ID != id {
			return fmt.Errorf("invalid access checkpoint: entry %q", id)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = state.Requests
	return nil
}
