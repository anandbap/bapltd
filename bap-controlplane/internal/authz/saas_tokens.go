package authz

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"bap-controlplane/pkg/types"
)

var (
	ErrTokenNotFound           = errors.New("SaaS delegated token not found in registry")
	ErrTokenExpired            = errors.New("SaaS delegated token has expired")
	ErrTokenRevoked            = errors.New("SaaS delegated token has been revoked")
	ErrSessionBindingViolation = errors.New("SaaSTokenSessionBindingViolation: token cannot be reused outside of attested session context")
	ErrScopeNotPermitted       = errors.New("requested scope exceeds token's bound authority")
	ErrGrantAlreadyBurned      = errors.New("GrantAlreadyBurned: single-use grant token has already been consumed")
	ErrTokenExists             = errors.New("SaaS delegated token ID is already bound")
)

// SaaSTokenBinding represents a third-party or cloud OAuth token bound to an attested BAP session
type SaaSTokenBinding struct {
	TokenID        string    `json:"token_id"`
	SaaSProvider   string    `json:"saas_provider"` // e.g. "salesforce", "workato", "slack", "github"
	BoundSessionID string    `json:"bound_session_id"`
	BoundAgentID   string    `json:"bound_agent_id"`
	BoundUserEmail string    `json:"bound_user_email,omitempty"`
	Scopes         []string  `json:"scopes"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	MaxUses        int       `json:"max_uses,omitempty"`
	UseCount       int       `json:"use_count"`
	Status         string    `json:"status"` // "active", "revoked", "expired", "burned"
	RevokeReason   string    `json:"revoke_reason,omitempty"`
}

// maxBindings keeps one caller from growing the checkpoint without limit. They live 15 minutes at most.
const maxBindings = 10000

// SaaSTokenManager governs the issuance, session-binding, and verification of SaaS OAuth tokens
type SaaSTokenManager struct {
	mu           sync.RWMutex
	tokens       map[string]*SaaSTokenBinding
	burnedGrants map[string]time.Time
	// RecordUse, when set, records a used single-use token in the database in place of burnedGrants, and
	// reports whether this was its first use. Every node on the database then refuses the second one, and
	// so does a restarted node. Set it before serving.
	RecordUse func(key []byte, expires time.Time) (bool, error)
	exchanges []*types.OBOTokenExchangeRecord
}

// NewSaaSTokenManager creates a new SaaSTokenManager
func NewSaaSTokenManager() *SaaSTokenManager {
	return &SaaSTokenManager{
		tokens:       make(map[string]*SaaSTokenBinding),
		burnedGrants: make(map[string]time.Time),
		exchanges:    make([]*types.OBOTokenExchangeRecord, 0),
	}
}

// singleUseRetention is how long a used token is remembered. Many subject tokens carry no expiry of
// their own to go by.
const singleUseRetention = 30 * 24 * time.Hour

// BurnGrantOnce atomically burns a grant or subject token, rejecting replay attempts
func (m *SaaSTokenManager) BurnGrantOnce(grantToken string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	trimmed := strings.TrimSpace(grantToken)
	if trimmed == "" {
		return false, "MissingGrantToken", errors.New("grantToken is required")
	}

	if m.RecordUse != nil {
		key := sha256.Sum256([]byte("bap/sts-single-use\x00" + trimmed))
		first, err := m.RecordUse(key[:], time.Now().UTC().Add(singleUseRetention))
		if err != nil {
			return false, "SingleUseStoreUnavailable", err
		}
		if !first {
			return false, "GrantAlreadyBurned", fmt.Errorf("%w: single-use grant token was already consumed", ErrGrantAlreadyBurned)
		}
		return true, "GrantBurnedSuccessfully", nil
	}

	if burnedAt, exists := m.burnedGrants[trimmed]; exists {
		reason := fmt.Sprintf("GrantAlreadyBurned: single-use grant token was already consumed at %s", burnedAt.Format(time.RFC3339))
		return false, "GrantAlreadyBurned", fmt.Errorf("%w: %s", ErrGrantAlreadyBurned, reason)
	}

	m.burnedGrants[trimmed] = time.Now().UTC()
	return true, "GrantBurnedSuccessfully", nil
}

// RecordExchange records an RFC 8693 token exchange event for audit & inspector UI
func (m *SaaSTokenManager) RecordExchange(record *types.OBOTokenExchangeRecord) {
	if record == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Keep up to 500 recent exchanges
	if len(m.exchanges) >= 500 {
		m.exchanges = m.exchanges[1:]
	}
	m.exchanges = append(m.exchanges, record)
}

// ListExchanges returns a snapshot of recorded RFC 8693 token exchange events
func (m *SaaSTokenManager) ListExchanges() []*types.OBOTokenExchangeRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()

	res := make([]*types.OBOTokenExchangeRecord, len(m.exchanges))
	copy(res, m.exchanges)
	return res
}

// BindToken creates an attested binding between an OAuth/SaaS token and a specific active BAP session
func (m *SaaSTokenManager) BindToken(provider, customTokenID, sessionID, agentID, userEmail string, scopes []string, ttl time.Duration) (*SaaSTokenBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("sessionID is required to bind a SaaS token")
	}

	tokenID := customTokenID
	if tokenID == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		tokenID = fmt.Sprintf("saas-%s-%s", strings.ToLower(provider), hex.EncodeToString(b))
	}

	// Binding an ID again would replace its session and undo a revocation or a spent use.
	if _, exists := m.tokens[tokenID]; exists {
		return nil, ErrTokenExists
	}
	if len(m.tokens) >= maxBindings {
		for id, b := range m.tokens {
			if time.Now().After(b.ExpiresAt) {
				delete(m.tokens, id)
			}
		}
		if len(m.tokens) >= maxBindings {
			return nil, errors.New("too many live SaaS token bindings; retry when some have expired")
		}
	}

	if ttl <= 0 {
		ttl = 15 * time.Minute // Short-lived BAP authority invariant
	}

	now := time.Now().UTC()
	binding := &SaaSTokenBinding{
		TokenID:        tokenID,
		SaaSProvider:   strings.ToLower(provider),
		BoundSessionID: sessionID,
		BoundAgentID:   agentID,
		BoundUserEmail: userEmail,
		Scopes:         scopes,
		IssuedAt:       now,
		ExpiresAt:      now.Add(ttl),
		Status:         "active",
		UseCount:       0,
	}

	m.tokens[tokenID] = binding
	return binding, nil
}

// VerifyUsage verifies that the token is used strictly within its bound session context
func (m *SaaSTokenManager) VerifyUsage(tokenID, callingSessionID, requestedScope string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	binding, exists := m.tokens[tokenID]
	if !exists {
		return false, "TokenNotFound", ErrTokenNotFound
	}

	if binding.Status == "revoked" {
		return false, "TokenRevoked", fmt.Errorf("%w: %s", ErrTokenRevoked, binding.RevokeReason)
	}

	now := time.Now().UTC()
	if now.After(binding.ExpiresAt) {
		binding.Status = "expired"
		return false, "TokenExpired", ErrTokenExpired
	}

	// Invariant: SaaS OAuth tokens cannot be reused outside of attested BAP session contexts
	if binding.BoundSessionID != callingSessionID {
		reason := fmt.Sprintf("SaaSTokenSessionBindingViolation: token bound to session %q cannot be used in session %q",
			binding.BoundSessionID, callingSessionID)
		return false, "SessionBindingViolation", fmt.Errorf("%w: %s", ErrSessionBindingViolation, reason)
	}

	// Single-use / Max-use invariant enforcement (BAP-810)
	if binding.MaxUses > 0 && binding.UseCount >= binding.MaxUses {
		binding.Status = "burned"
		return false, "GrantAlreadyBurned", ErrGrantAlreadyBurned
	}

	// Verify scope if specified
	if requestedScope != "" {
		scopeAllowed := false
		for _, s := range binding.Scopes {
			if s == "*" || s == requestedScope || strings.HasPrefix(requestedScope, s+":") {
				scopeAllowed = true
				break
			}
		}
		if !scopeAllowed {
			return false, "ScopeExceeded", fmt.Errorf("%w: requested scope %q not in %v", ErrScopeNotPermitted, requestedScope, binding.Scopes)
		}
	}

	binding.UseCount++
	return true, "Authorized", nil
}

// RevokeToken marks a token as revoked across the fleet
func (m *SaaSTokenManager) RevokeToken(tokenID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	binding, exists := m.tokens[tokenID]
	if !exists {
		return ErrTokenNotFound
	}

	binding.Status = "revoked"
	binding.RevokeReason = reason
	return nil
}

// ListBindings returns a snapshot of all token bindings
func (m *SaaSTokenManager) ListBindings() []*SaaSTokenBinding {
	m.mu.RLock()
	defer m.mu.RUnlock()

	res := make([]*SaaSTokenBinding, 0, len(m.tokens))
	for _, b := range m.tokens {
		cp := *b
		res = append(res, &cp)
	}
	return res
}
