// Package writeapproval holds requests to approve one exact write from a degraded session, and the
// decisions on them (ADR-011). It stores and matches. It authenticates nobody: the caller must take
// the requester from a verified grant and the approver from a sign-in.
package writeapproval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Status string

const (
	Pending  Status = "PENDING"
	Approved Status = "APPROVED"
	Denied   Status = "DENIED"
	Used     Status = "USED"
	Expired  Status = "EXPIRED"
)

const (
	// DefaultApprovalLifetime applies when an approver gives none.
	DefaultApprovalLifetime = 5 * time.Minute
	// MaxApprovalLifetime bounds how long an approval can wait to be used.
	MaxApprovalLifetime = 15 * time.Minute

	// pendingLifetime is how long a request waits for a decision, and how long a denial stands.
	pendingLifetime = 15 * time.Minute
	// retention is how long a finished request stays readable. The audit log is the lasting record.
	retention = 24 * time.Hour
	// maxPendingPerInstance keeps one workstation from burying the approver.
	maxPendingPerInstance = 20
)

var (
	ErrIncomplete       = errors.New("a write needs a subject, instance, session, action, resource and request digest")
	ErrTooManyPending   = errors.New("this workstation already has the most write approvals that may wait at once")
	ErrNotFound         = errors.New("write approval request not found")
	ErrNotPending       = errors.New("write approval request is not waiting for a decision")
	ErrApproverRequired = errors.New("a decision needs an approver")
	ErrLifetime         = errors.New("approval lifetime is out of range")
	ErrNoApproval       = errors.New("no unused approval matches this write")
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Operation identifies one write. Two writes are the same only if every field is equal. Resource is
// kept as given and shown to the approver, so a caller removes secrets from it first; the digest
// still covers the whole request.
type Operation struct {
	Subject    string `json:"subject"`
	InstanceID string `json:"instance_id"`
	SessionID  string `json:"session_id"`
	UserEmail  string `json:"user_email,omitempty"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	Digest     string `json:"request_digest"`
	// Detail is the fields of the call an approver decides on, such as the amount and the record.
	Detail string `json:"detail,omitempty"`
	// OtherPerson means the requester may not approve this one, whatever the organization's default.
	OtherPerson bool `json:"other_person,omitempty"`
}

func (op Operation) complete() bool {
	for _, value := range []string{op.Subject, op.InstanceID, op.SessionID, op.Action, op.Resource} {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return digestPattern.MatchString(op.Digest)
}

// Request is one write waiting for, or holding, a decision.
type Request struct {
	ID          string    `json:"id"`
	Operation   Operation `json:"operation"`
	Status      Status    `json:"status"`
	RequestedAt time.Time `json:"requested_at"`
	// ExpiresAt ends the wait for a decision, the time to use an approval, or the time a denial stands.
	ExpiresAt time.Time  `json:"expires_at"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	// GrantID is the grant consumed together with the approval.
	GrantID string     `json:"grant_id,omitempty"`
	UsedAt  *time.Time `json:"used_at,omitempty"`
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

// snapshot copies a request, reporting a lapsed one as expired.
func snapshot(r *Request, now time.Time) Request {
	out := *r
	if (out.Status == Pending || out.Status == Approved) && !now.Before(out.ExpiresAt) {
		out.Status = Expired
	}
	if r.DecidedAt != nil {
		at := *r.DecidedAt
		out.DecidedAt = &at
	}
	if r.UsedAt != nil {
		at := *r.UsedAt
		out.UsedAt = &at
	}
	return out
}

// Open returns the request for a write, creating a pending one if there is none to return. A pending
// or approved request is returned as it is, and so is a denial that still stands, so that asking
// again neither repeats the question nor reopens the answer.
func (s *Store) Open(op Operation) (Request, error) {
	if !op.complete() {
		return Request{}, ErrIncomplete
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	pending := 0
	for id, r := range s.requests {
		if now.Sub(r.ExpiresAt) > retention {
			delete(s.requests, id)
			continue
		}
		current := snapshot(r, now)
		if r.Operation == op && (current.Status == Pending || current.Status == Approved || (current.Status == Denied && now.Before(r.ExpiresAt))) {
			return current, nil
		}
		if current.Status == Pending && r.Operation.InstanceID == op.InstanceID {
			pending++
		}
	}
	if pending >= maxPendingPerInstance {
		return Request{}, ErrTooManyPending
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return Request{}, fmt.Errorf("write approval ID: %w", err)
	}
	r := &Request{ID: "wa-" + hex.EncodeToString(random), Operation: op, Status: Pending, RequestedAt: now, ExpiresAt: now.Add(pendingLifetime)}
	s.requests[r.ID] = r
	return snapshot(r, now), nil
}

// Decide records an approver's answer to a pending request. A zero lifetime means the default.
func (s *Store) Decide(id string, approve bool, approver string, lifetime time.Duration) (Request, error) {
	if strings.TrimSpace(approver) == "" {
		return Request{}, ErrApproverRequired
	}
	if lifetime == 0 {
		lifetime = DefaultApprovalLifetime
	}
	if approve && (lifetime < 0 || lifetime > MaxApprovalLifetime) {
		return Request{}, ErrLifetime
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	r, ok := s.requests[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	if snapshot(r, now).Status != Pending {
		return Request{}, ErrNotPending
	}
	if approve {
		r.Status, r.ExpiresAt = Approved, now.Add(lifetime)
	} else {
		r.Status, r.ExpiresAt = Denied, now.Add(pendingLifetime)
	}
	r.DecidedBy, r.DecidedAt = approver, &now
	return snapshot(r, now), nil
}

// Approved reports whether an unused approval matches this write. It spends nothing.
func (s *Store) Approved(op Operation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, r := range s.requests {
		if r.Operation == op && snapshot(r, now).Status == Approved {
			return true
		}
	}
	return false
}

// Use spends the approval of exactly this write, once.
func (s *Store) Use(op Operation, grantID string) (Request, error) {
	if !op.complete() || grantID == "" {
		return Request{}, ErrIncomplete
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, r := range s.requests {
		if r.Operation == op && snapshot(r, now).Status == Approved {
			r.Status, r.GrantID, r.UsedAt = Used, grantID, &now
			return snapshot(r, now), nil
		}
	}
	return Request{}, ErrNoApproval
}

// Get returns one request.
func (s *Store) Get(id string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	return snapshot(r, s.now()), nil
}

// List returns every retained request, newest first.
func (s *Store) List() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]Request, 0, len(s.requests))
	for _, r := range s.requests {
		out = append(out, snapshot(r, now))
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
		return fmt.Errorf("invalid write approval checkpoint: missing Requests")
	}
	for id, r := range state.Requests {
		if r == nil || r.ID != id {
			return fmt.Errorf("invalid write approval checkpoint: entry %q", id)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = state.Requests
	return nil
}
