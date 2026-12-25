package hitl

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrDuplicateRequestThrottled = errors.New("ApprovalFatigueThrottled: duplicate escalation suppressed to prevent reviewer fatigue")
	ErrMaxAttemptsExceeded       = errors.New("MaxEscalationAttemptsExceeded: task has exceeded maximum allowed escalation attempts")
	ErrEscalationNotFound        = errors.New("EscalationNotFound: escalation request not found")
	ErrEscalationAlreadyResolved = errors.New("EscalationAlreadyResolved: escalation request has already been decided")
)

type RiskRating string

const (
	RiskLow      RiskRating = "LOW"
	RiskMedium   RiskRating = "MEDIUM"
	RiskHigh     RiskRating = "HIGH"
	RiskCritical RiskRating = "CRITICAL"
)

type EscalationStatus string

const (
	StatusPending   EscalationStatus = "PENDING"
	StatusApproved  EscalationStatus = "APPROVED"
	StatusDenied    EscalationStatus = "DENIED"
	StatusThrottled EscalationStatus = "THROTTLED"
)

// EscalationRequest encapsulates the complete task context for a human reviewer
type EscalationRequest struct {
	EscalationID   string           `json:"escalation_id"`
	TaskID         string           `json:"task_id"`
	SessionID      string           `json:"session_id"`
	AgentID        string           `json:"agent_id"`
	Resource       string           `json:"resource"`
	Action         string           `json:"action"`
	Reason         string           `json:"reason"`
	RiskRating     RiskRating       `json:"risk_rating"`
	RequestedAt    time.Time        `json:"requested_at"`
	ResolvedAt     *time.Time       `json:"resolved_at,omitempty"`
	ReviewerEmail  string           `json:"reviewer_email,omitempty"`
	Status         EscalationStatus `json:"status"`
	EphemeralGrant string           `json:"ephemeral_grant,omitempty"`
	ExpiresAt      *time.Time       `json:"expires_at,omitempty"`
	// Requester is taken from the credential that created the request, never from its body. It is
	// empty for a request made with the administrator credential.
	Requester Requester `json:"requester"`
	// ResolvedWith names the credential that decided the request. ReviewerEmail is what that caller
	// typed and is not verified.
	ResolvedWith string `json:"resolved_with,omitempty"`
}

// Requester identifies the enrolled workstation that asked for an escalation.
type Requester struct {
	InstanceID string `json:"instance_id,omitempty"`
	AppID      string `json:"app_id,omitempty"`
	UserEmail  string `json:"user_email,omitempty"`
}

// EscalationManager governs contextual task step-up escalation and approval fatigue throttling
type EscalationManager struct {
	mu                 sync.Mutex
	signingSecret      []byte
	cooldownDuration   time.Duration
	maxAttemptsPerTask int
	requests           map[string]*EscalationRequest
	recentAttempts     map[string]time.Time // key (taskID:resource:action) -> lastRequestedAt
	taskAttemptCounts  map[string]int       // taskID -> total escalation requests
}

// NewEscalationManager initializes the HITL escalation subsystem. With an empty secret, grants are
// signed with a random key that lasts as long as the process.
func NewEscalationManager(secret string, cooldown time.Duration, maxAttempts int) *EscalationManager {
	key := []byte(secret)
	if secret == "" {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			panic("hitl: no random source for the escalation signing key: " + err.Error())
		}
	}
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	return &EscalationManager{
		signingSecret:      key,
		cooldownDuration:   cooldown,
		maxAttemptsPerTask: maxAttempts,
		requests:           make(map[string]*EscalationRequest),
		recentAttempts:     make(map[string]time.Time),
		taskAttemptCounts:  make(map[string]int),
	}
}

// computeDeduplicationKey creates a unique key per task, resource, and action
func computeDeduplicationKey(taskID, resource, action string) string {
	return fmt.Sprintf("%s|%s|%s", strings.TrimSpace(taskID), strings.TrimSpace(resource), strings.TrimSpace(action))
}

// AssessRisk calculates a risk rating based on requested action and resource
func AssessRisk(resource, action string) RiskRating {
	resLower := strings.ToLower(resource)
	actLower := strings.ToLower(action)

	if strings.Contains(actLower, "drop") || strings.Contains(actLower, "delete") || strings.Contains(resLower, "production") || strings.Contains(resLower, "prod") {
		return RiskCritical
	}
	if strings.Contains(actLower, "write") || strings.Contains(actLower, "modify") || strings.Contains(actLower, "upload") || strings.Contains(resLower, "s3://") {
		return RiskHigh
	}
	if strings.Contains(actLower, "deploy") || strings.Contains(actLower, "restart") {
		return RiskMedium
	}
	return RiskLow
}

// RequestEscalation submits a request that no workstation is named on
func (em *EscalationManager) RequestEscalation(taskID, sessionID, agentID, resource, action, reason string) (*EscalationRequest, error) {
	return em.RequestEscalationFrom(Requester{}, taskID, sessionID, agentID, resource, action, reason)
}

// RequestEscalationFrom submits a new out-of-scope escalation request with approval fatigue
// suppression. Suppression and attempt limits are counted per workstation, so one cannot use up
// another's by naming the same task.
func (em *EscalationManager) RequestEscalationFrom(requester Requester, taskID, sessionID, agentID, resource, action, reason string) (*EscalationRequest, error) {
	em.mu.Lock()
	defer em.mu.Unlock()

	now := time.Now().UTC()
	attemptKey := taskID
	if requester.InstanceID != "" {
		attemptKey = requester.InstanceID + "|" + taskID
	}
	dedupKey := computeDeduplicationKey(attemptKey, resource, action)

	em.pruneLocked(now)

	// 1. Fatigue Prevention: Check duplicate request within cooldown window
	if lastReq, exists := em.recentAttempts[dedupKey]; exists {
		if now.Sub(lastReq) < em.cooldownDuration {
			remaining := em.cooldownDuration - now.Sub(lastReq)
			return nil, fmt.Errorf("%w: duplicate request within cooldown window (retry allowed in %v)", ErrDuplicateRequestThrottled, remaining.Round(time.Second))
		}
	}

	// 2. Max attempts check
	attempts := em.taskAttemptCounts[attemptKey]
	if attempts >= em.maxAttemptsPerTask {
		return nil, fmt.Errorf("%w: task %s reached maximum allowed %d escalations", ErrMaxAttemptsExceeded, taskID, em.maxAttemptsPerTask)
	}

	// 3. Generate unique Escalation ID
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	escID := fmt.Sprintf("esc-%x", b)

	risk := AssessRisk(resource, action)

	req := &EscalationRequest{
		EscalationID: escID,
		TaskID:       taskID,
		SessionID:    sessionID,
		AgentID:      agentID,
		Resource:     resource,
		Action:       action,
		Reason:       reason,
		RiskRating:   risk,
		RequestedAt:  now,
		Status:       StatusPending,
		Requester:    requester,
	}

	em.requests[escID] = req
	em.recentAttempts[dedupKey] = now
	em.taskAttemptCounts[attemptKey] = attempts + 1

	return req, nil
}

// ResolveEscalation applies a decision to an active escalation request. resolvedWith names the
// credential the caller authenticated with; the optional value keeps older callers valid.
func (em *EscalationManager) ResolveEscalation(escalationID, decision, reviewerEmail string, ttlDuration time.Duration, resolvedWith ...string) (*EscalationRequest, error) {
	em.mu.Lock()
	defer em.mu.Unlock()

	req, exists := em.requests[escalationID]
	if !exists {
		return nil, ErrEscalationNotFound
	}

	if req.Status != StatusPending {
		return nil, fmt.Errorf("%w: request is currently %s", ErrEscalationAlreadyResolved, req.Status)
	}

	now := time.Now().UTC()
	req.ResolvedAt = &now
	req.ReviewerEmail = reviewerEmail
	req.ResolvedWith = strings.Join(resolvedWith, ",")

	decisionLower := strings.ToLower(strings.TrimSpace(decision))
	if decisionLower == "approve" || decisionLower == "approved" || decisionLower == "allow" {
		req.Status = StatusApproved

		// Mint short-lived, task-scoped ephemeral grant
		if ttlDuration <= 0 {
			ttlDuration = 5 * time.Minute
		}
		exp := now.Add(ttlDuration)
		req.ExpiresAt = &exp

		// Cryptographic HMAC-signed single-task token
		rawGrant := fmt.Sprintf("task-grant-%s-%s-%s-%d", req.TaskID, req.Action, escalationID, exp.Unix())
		mac := hmac.New(sha256.New, em.signingSecret)
		mac.Write([]byte(rawGrant))
		sig := hex.EncodeToString(mac.Sum(nil))[:16]

		req.EphemeralGrant = fmt.Sprintf("%s.%s", rawGrant, sig)
	} else {
		req.Status = StatusDenied
	}

	return req, nil
}

// GetEscalation queries an escalation request by ID
func (em *EscalationManager) GetEscalation(escalationID string) (*EscalationRequest, error) {
	em.mu.Lock()
	defer em.mu.Unlock()

	req, exists := em.requests[escalationID]
	if !exists {
		return nil, ErrEscalationNotFound
	}
	return req, nil
}

// ListEscalations returns all escalation requests
func (em *EscalationManager) ListEscalations() []*EscalationRequest {
	em.mu.Lock()
	defer em.mu.Unlock()

	res := make([]*EscalationRequest, 0, len(em.requests))
	for _, r := range em.requests {
		res = append(res, r)
	}
	return res
}

// escalationRetention is how long a finished request still counts towards its task's limit.
const escalationRetention = 7 * 24 * time.Hour

// pruneLocked forgets old requests, so that the checkpoint does not grow for ever. A task's attempt
// count goes only when none of its requests are left.
func (em *EscalationManager) pruneLocked(now time.Time) {
	live := map[string]bool{}
	for id, r := range em.requests {
		last := r.RequestedAt
		if r.ExpiresAt != nil && r.ExpiresAt.After(last) {
			last = *r.ExpiresAt
		}
		if now.Sub(last) > escalationRetention {
			delete(em.requests, id)
			continue
		}
		key := r.TaskID
		if r.Requester.InstanceID != "" {
			key = r.Requester.InstanceID + "|" + r.TaskID
		}
		live[key] = true
	}
	for key := range em.taskAttemptCounts {
		if !live[key] {
			delete(em.taskAttemptCounts, key)
		}
	}
	for key, at := range em.recentAttempts {
		if now.Sub(at) > escalationRetention {
			delete(em.recentAttempts, key)
		}
	}
}
