package intent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrTaskNotFound     = errors.New("IntentAttestationError: task intent not found in registry")
	ErrTaskExpired      = errors.New("IntentAttestationError: task intent attestation has expired")
	ErrIntentDrift      = errors.New("TaskIntentDriftViolation: attempted operation diverges from attested task intent")
	ErrInvalidSignature = errors.New("IntentAttestationError: cryptographic intent signature mismatch")
	ErrTaskAttested     = errors.New("IntentAttestationError: task intent is already attested and cannot be replaced")
)

// IntentAttestation represents an immutable, signed task context bound to an agent session
type IntentAttestation struct {
	TaskID            string    `json:"task_id"`
	SessionID         string    `json:"session_id"`
	RootOperatorEmail string    `json:"root_operator_email"`
	GoalDescription   string    `json:"goal_description"`
	IntentDigest      string    `json:"intent_digest"`
	PermittedEnvs     []string  `json:"permitted_envs"`
	PermittedActions  []string  `json:"permitted_actions"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	Signature         string    `json:"signature"`
	// Source says who declared the task: SourceOperator (a person or a system the agent does not
	// control) or SourceWorkstation.
	Source string `json:"source,omitempty"`
}

const (
	SourceOperator    = "operator"
	SourceWorkstation = "workstation"
)

// digest covers every field that bounds the task, so that none can be changed afterwards.
func (a *IntentAttestation) digest() string {
	raw, _ := json.Marshal([]any{a.TaskID, a.SessionID, a.RootOperatorEmail, a.GoalDescription,
		a.PermittedEnvs, a.PermittedActions, a.IssuedAt.Unix(), a.ExpiresAt.Unix(), a.Source})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (m *IntentManager) sign(digest string) string {
	mac := hmac.New(sha256.New, m.signingKey)
	mac.Write([]byte(digest))
	return hex.EncodeToString(mac.Sum(nil))
}

// ForSession returns every task bound to the session, expired ones included, oldest first.
func (m *IntentManager) ForSession(sessionID string) []IntentAttestation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []IntentAttestation
	for _, a := range m.attestations {
		if a.SessionID == sessionID {
			out = append(out, *a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].IssuedAt.Equal(out[j].IssuedAt) {
			return out[i].IssuedAt.Before(out[j].IssuedAt)
		}
		return out[i].TaskID < out[j].TaskID
	})
	return out
}

// IntentManager provides cryptographically signed intent bindings and anti-drift verification
type IntentManager struct {
	mu           sync.RWMutex
	signingKey   []byte
	attestations map[string]*IntentAttestation
}

// NewIntentManager creates an initialized IntentManager. With an empty secret, attestations are
// signed with a random key that lasts as long as the process, as the attestations do.
func NewIntentManager(secret string) *IntentManager {
	key := []byte(secret)
	if secret == "" {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			panic("intent: no random source for the signing key: " + err.Error())
		}
	}
	return &IntentManager{
		signingKey:   key,
		attestations: make(map[string]*IntentAttestation),
	}
}

// AttestIntent creates and cryptographically signs an immutable task intent binding
func (m *IntentManager) AttestIntent(taskID, sessionID, email, goal string, envs, actions []string, ttl time.Duration, source ...string) (*IntentAttestation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("taskID is required for intent attestation")
	}
	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("sessionID is required for intent attestation")
	}

	// Old ones go, a week after they expired: until then the task cannot be attested again.
	for id, old := range m.attestations {
		if time.Since(old.ExpiresAt) > 7*24*time.Hour {
			delete(m.attestations, id)
		}
	}

	// Replacing one would let a later caller widen what the task may do.
	if _, exists := m.attestations[taskID]; exists {
		return nil, ErrTaskAttested
	}

	if ttl <= 0 {
		ttl = 30 * time.Minute
	}

	now := time.Now().UTC()
	from := SourceWorkstation
	if len(source) > 0 && source[0] != "" {
		from = source[0]
	}

	att := &IntentAttestation{
		TaskID:            taskID,
		SessionID:         sessionID,
		RootOperatorEmail: email,
		GoalDescription:   goal,
		PermittedEnvs:     envs,
		PermittedActions:  actions,
		IssuedAt:          now,
		ExpiresAt:         now.Add(ttl),
		Source:            from,
	}
	att.IntentDigest = att.digest()
	att.Signature = m.sign(att.IntentDigest)

	m.attestations[taskID] = att
	return att, nil
}

// VerifyActionAgainstIntent enforces that the attempted action does not diverge from the attested intent
func (m *IntentManager) VerifyActionAgainstIntent(taskID, attemptedAction, targetEnv string) (bool, string, error) {
	m.mu.RLock()
	att, exists := m.attestations[taskID]
	m.mu.RUnlock()

	if !exists {
		return false, "TaskNotFound", fmt.Errorf("%w: task %q", ErrTaskNotFound, taskID)
	}

	// 1. Expiration Check
	if time.Now().UTC().After(att.ExpiresAt) {
		return false, "TaskExpired", fmt.Errorf("%w: task %q expired at %s", ErrTaskExpired, taskID, att.ExpiresAt.Format(time.RFC3339))
	}

	// 2. The signature is checked against the fields as they are now, not a stored summary of them.
	if !hmac.Equal([]byte(att.Signature), []byte(m.sign(att.digest()))) {
		return false, "SignatureMismatch", ErrInvalidSignature
	}

	// 3. Only a declared environment. A call that names none is not in the list.
	declared := func(list []string, value string) bool {
		return value != "" && slices.ContainsFunc(list, func(v string) bool { return v == "*" || strings.EqualFold(v, value) })
	}
	if !declared(att.PermittedEnvs, targetEnv) {
		reason := fmt.Sprintf("TaskIntentDriftViolation: attempted action targets environment %q but task is strictly bound to %v",
			targetEnv, att.PermittedEnvs)
		return false, "EnvironmentDrift", fmt.Errorf("%w: %s", ErrIntentDrift, reason)
	}

	// 4. Only a declared action.
	if !declared(att.PermittedActions, attemptedAction) {
		status := "UndeclaredAction"
		lower := strings.ToLower(attemptedAction)
		for _, word := range []string{"delete_volume", "drop_database", "drop_table", "destroy", "purge_backups"} {
			if strings.Contains(lower, word) {
				status = "DestructiveActionDrift"
			}
		}
		reason := fmt.Sprintf("TaskIntentDriftViolation: operation %q is not in the declared task", attemptedAction)
		return false, status, fmt.Errorf("%w: %s", ErrIntentDrift, reason)
	}

	return true, "IntentVerified", nil
}

// GetAttestation retrieves an active task intent attestation
func (m *IntentManager) GetAttestation(taskID string) (*IntentAttestation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	att, exists := m.attestations[taskID]
	if !exists {
		return nil, ErrTaskNotFound
	}
	cp := *att
	return &cp, nil
}
