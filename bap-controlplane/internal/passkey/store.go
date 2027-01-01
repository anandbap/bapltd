package passkey

// The control plane's passkeys and the approvals waiting on them. It authenticates nobody: the
// caller takes the user from a sign-in or a verified workstation credential.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"

	// maxRequestLifetime bounds how long a request can wait for its person.
	maxRequestLifetime = 24 * time.Hour
	// retention is how long a finished request stays readable. The audit log is the lasting record.
	retention = 24 * time.Hour
	// maxPendingPerWorkstation keeps one workstation from burying its user.
	maxPendingPerWorkstation = 20
	maxKeysPerUser           = 10
)

var (
	ErrCredential     = errors.New("a passkey needs a user, credential ID, supported public key, site and origin")
	ErrDuplicate      = errors.New("that passkey or request already exists")
	ErrTooMany        = errors.New("too many passkeys or waiting requests")
	ErrNotFound       = errors.New("not found")
	ErrNotPending     = errors.New("the request is not waiting for a decision")
	ErrRequest        = errors.New("the approval request is incomplete or has a bad expiry")
	ErrDeciderMissing = errors.New("a decision needs a person")
)

// Credential is an enrolled passkey and what has happened to it.
type Credential struct {
	Key
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokedBy      string     `json:"revoked_by,omitempty"`
	SignCount      uint32     `json:"sign_count"`
	BackupEligible bool       `json:"backup_eligible"`
	BackedUp       bool       `json:"backed_up"`
	// AwaitingAdmin holds back a passkey that only a workstation vouched for: a program on that
	// machine could have made it. It approves nothing until an administrator confirms it.
	AwaitingAdmin bool   `json:"awaiting_admin,omitempty"`
	Workstation   string `json:"workstation,omitempty"` // where the enrollment link came from
	ConfirmedBy   string `json:"confirmed_by,omitempty"`
}

// PendingRequest is one approval request and its outcome.
type PendingRequest struct {
	Request   Request `json:"request"`
	Nonce     []byte  `json:"nonce"`
	Status    string  `json:"status"`
	DecidedBy string  `json:"decided_by,omitempty"`
	Record    *Record `json:"record,omitempty"`
}

// Store keeps both. All methods return copies.
type Store struct {
	mu          sync.Mutex
	credentials map[string]*Credential // by base64url credential ID
	requests    map[string]*PendingRequest
	now         func() time.Time
}

func NewStore() *Store {
	return &Store{credentials: map[string]*Credential{}, requests: map[string]*PendingRequest{}, now: func() time.Time { return time.Now().UTC() }}
}

func credentialName(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func copyCredential(c *Credential) Credential {
	out := *c
	out.CredentialID = bytes.Clone(c.CredentialID)
	out.PublicKey = bytes.Clone(c.PublicKey)
	out.LastUsedAt, out.RevokedAt = copyTime(c.LastUsedAt), copyTime(c.RevokedAt)
	return out
}

// Add stores a newly enrolled passkey. A credential ID is never reused, revoked or not.
func (s *Store) Add(c Credential) error {
	c.User = strings.ToLower(strings.TrimSpace(c.User))
	if c.User == "" || len(c.CredentialID) == 0 || c.RPID == "" || c.Origin == "" {
		return ErrCredential
	}
	if err := CheckPublicKey(c.PublicKey); err != nil {
		return ErrCredential
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := credentialName(c.CredentialID)
	if _, ok := s.credentials[name]; ok {
		return ErrDuplicate
	}
	held := 0 // waiting ones count too
	for _, other := range s.credentials {
		if other.RevokedAt == nil && strings.EqualFold(other.User, c.User) {
			held++
		}
	}
	if held >= maxKeysPerUser {
		return ErrTooMany
	}
	stored := copyCredential(&c)
	stored.CreatedAt = s.now()
	stored.RevokedAt, stored.LastUsedAt, stored.RevokedBy, stored.ConfirmedBy = nil, nil, "", ""
	s.credentials[name] = &stored
	return nil
}

// Confirm lets a waiting passkey approve.
func (s *Store) Confirm(credentialID []byte, by string) error {
	if strings.TrimSpace(by) == "" {
		return ErrDeciderMissing
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.credentials[credentialName(credentialID)]
	if !ok || c.RevokedAt != nil || !c.AwaitingAdmin {
		return ErrNotFound
	}
	c.AwaitingAdmin, c.ConfirmedBy = false, by
	return nil
}

func (s *Store) keysLocked(user string) []Key {
	var out []Key
	for _, c := range s.credentials {
		if c.RevokedAt == nil && !c.AwaitingAdmin && strings.EqualFold(c.User, user) {
			out = append(out, copyCredential(c).Key)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].CredentialID, out[j].CredentialID) < 0 })
	return out
}

// KeysFor returns a person's passkeys that can approve: neither revoked nor waiting.
func (s *Store) KeysFor(user string) []Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keysLocked(strings.TrimSpace(user))
}

// List returns every passkey, revoked ones included, oldest first.
func (s *Store) List() []Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Credential, 0, len(s.credentials))
	for _, c := range s.credentials {
		out = append(out, copyCredential(c))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return bytes.Compare(out[i].CredentialID, out[j].CredentialID) < 0
	})
	return out
}

// Revoke ends one passkey.
func (s *Store) Revoke(credentialID []byte, by string) error {
	if strings.TrimSpace(by) == "" {
		return ErrDeciderMissing
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.credentials[credentialName(credentialID)]
	if !ok || c.RevokedAt != nil {
		return ErrNotFound
	}
	now := s.now()
	c.RevokedAt, c.RevokedBy = &now, by
	return nil
}

// ResetUser ends all of a person's passkeys, so that they can enroll again.
func (s *Store) ResetUser(user, by string) error {
	if strings.TrimSpace(by) == "" {
		return ErrDeciderMissing
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found := false
	for _, c := range s.credentials {
		if c.RevokedAt == nil && strings.EqualFold(c.User, strings.TrimSpace(user)) {
			at := now
			c.RevokedAt, c.RevokedBy, found = &at, by, true
		}
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

func (s *Store) view(p *PendingRequest) PendingRequest {
	out := *p
	out.Request.Actions = append([]string(nil), p.Request.Actions...)
	out.Request.Resources = append([]string(nil), p.Request.Resources...)
	out.Nonce = bytes.Clone(p.Nonce)
	if p.Record != nil {
		rec := *p.Record
		out.Record = &rec
	}
	if out.Status == StatusPending {
		if at, err := time.Parse(time.RFC3339, p.Request.ExpiresAt); err != nil || !s.now().Before(at) {
			out.Status = StatusExpired
		}
	}
	return out
}

// Pending files a request with the nonce its passkey will sign over.
func (s *Store) Pending(r Request, nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	expires, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if r.Version != 1 || r.RequestID == "" || r.User == "" || r.Workstation == "" || len(nonce) != 32 ||
		err != nil || !expires.After(now) || expires.After(now.Add(maxRequestLifetime)) {
		return ErrRequest
	}
	waiting := 0
	for id, p := range s.requests {
		if at, err := time.Parse(time.RFC3339, p.Request.ExpiresAt); err != nil || now.Sub(at) > retention {
			delete(s.requests, id)
			continue
		}
		if p.Request.Workstation == r.Workstation && s.view(p).Status == StatusPending {
			waiting++
		}
	}
	if _, ok := s.requests[r.RequestID]; ok {
		return ErrDuplicate
	}
	if waiting >= maxPendingPerWorkstation {
		return ErrTooMany
	}
	r.Actions = append([]string(nil), r.Actions...)
	r.Resources = append([]string(nil), r.Resources...)
	s.requests[r.RequestID] = &PendingRequest{Request: r, Nonce: bytes.Clone(nonce), Status: StatusPending}
	return nil
}

// ListPending returns the requests still unanswered and not expired, oldest first.
func (s *Store) ListPending() []PendingRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PendingRequest
	for _, p := range s.requests {
		if v := s.view(p); v.Status == StatusPending {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].Request.CreatedAt, out[j].Request.CreatedAt; a != b {
			return a < b
		}
		return out[i].Request.RequestID < out[j].Request.RequestID
	})
	return out
}

// Get returns one request.
func (s *Store) Get(requestID string) (PendingRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.requests[requestID]
	if !ok {
		return PendingRequest{}, false
	}
	return s.view(p), true
}

// Complete approves a waiting request, once, with a record signed by one of its person's passkeys.
// The signature is checked here so that a revocation cannot slip between the check and the decision.
func (s *Store) Complete(rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.requests[rec.Request.RequestID]
	if !ok {
		return ErrNotFound
	}
	if s.view(p).Status != StatusPending {
		return ErrNotPending
	}
	filed, err := Canonical(p.Request)
	if err != nil {
		return err
	}
	signed, err := Canonical(rec.Request)
	if err != nil {
		return err
	}
	if !bytes.Equal(filed, signed) || !bytes.Equal(p.Nonce, rec.Nonce) {
		return invalid("the record is for a different request")
	}
	assertion, err := verifyRecord(rec, s.keysLocked(p.Request.User))
	if err != nil {
		return err
	}
	now := s.now()
	if c, ok := s.credentials[credentialName(rec.CredentialID)]; ok {
		c.LastUsedAt, c.SignCount = &now, assertion.SignCount
		c.BackupEligible, c.BackedUp = assertion.BackupEligible, assertion.BackedUp
	}
	stored := rec
	p.Status, p.DecidedBy, p.Record = StatusApproved, p.Request.User, &stored
	return nil
}

// Deny refuses a waiting request. It needs no passkey.
func (s *Store) Deny(requestID, by string) error {
	if strings.TrimSpace(by) == "" {
		return ErrDeciderMissing
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.requests[requestID]
	if !ok {
		return ErrNotFound
	}
	if s.view(p).Status != StatusPending {
		return ErrNotPending
	}
	p.Status, p.DecidedBy = StatusDenied, by
	return nil
}

type checkpointState struct {
	Credentials map[string]*Credential
	Requests    map[string]*PendingRequest
}

// MarshalCheckpoint and RestoreCheckpoint carry the store across a control-plane restart.
func (s *Store) MarshalCheckpoint() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(checkpointState{Credentials: s.credentials, Requests: s.requests})
}

func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpointState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Credentials == nil || state.Requests == nil {
		return fmt.Errorf("invalid passkey checkpoint: missing Credentials or Requests")
	}
	for name, c := range state.Credentials {
		if c == nil || credentialName(c.CredentialID) != name {
			return fmt.Errorf("invalid passkey checkpoint: credential %q", name)
		}
	}
	for id, p := range state.Requests {
		if p == nil || p.Request.RequestID != id {
			return fmt.Errorf("invalid passkey checkpoint: request %q", id)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credentials, s.requests = state.Credentials, state.Requests
	return nil
}
