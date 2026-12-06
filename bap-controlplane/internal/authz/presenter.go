package authz

import (
	"crypto"
	"fmt"
	"time"

	"bap-controlplane/pkg/jose"
)

// DPoPWindow bounds how old a DPoP proof or message signature may be.
const DPoPWindow = 60 * time.Second

// PresentedRequest is what a resource server observed about one request
// carrying a grant: the DPoP proof and the method and URI it must be bound to
// (RFC 9449).
type PresentedRequest struct {
	DPoP   string
	Method string
	URI    string
}

// VerifyPresenter checks that the request was sent by the holder of the key
// the grant is bound to (cnf.jkt), and records the proof's jti so it cannot
// be replayed. It returns the verified proof.
func (tm *TokenMinter) VerifyPresenter(claims *GrantClaims, token string, req PresentedRequest) (*jose.DPoPResult, error) {
	if claims.CnfJKT == "" {
		return nil, fmt.Errorf("grant is not bound to a key (no cnf.jkt); enroll an instance proof key before resource access")
	}
	now := time.Now()
	res, err := jose.VerifyDPoP(req.DPoP, req.Method, req.URI, token, claims.CnfJKT, now, DPoPWindow)
	if err != nil {
		return nil, err
	}
	if err := tm.markDPoPUsed(res.JKT, res.Claims.Jti, res.Claims.Iat); err != nil {
		return nil, err
	}
	return res, nil
}

// MarkDPoPUsed records a DPoP proof's jti, for endpoints that verify proofs
// themselves (the token endpoint). A second use is a replay (RFC 9449 §11.1).
func (tm *TokenMinter) MarkDPoPUsed(jkt, jti string, iat int64) error {
	return tm.markDPoPUsed(jkt, jti, iat)
}

// markDPoPUsed records a proof's jti; a second use is a replay.
func (tm *TokenMinter) markDPoPUsed(jkt, jti string, iat int64) error {
	now := time.Now().Unix()
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if now-tm.presenterLastPrune >= 5 {
		for k, issued := range tm.presenterNonces {
			if issued < now-int64(DPoPWindow/time.Second)-5 {
				delete(tm.presenterNonces, k)
			}
		}
		tm.presenterLastPrune = now
	}
	key := jkt + "\x00" + jti
	if _, used := tm.presenterNonces[key]; used || len(tm.presenterNonces) >= 100000 {
		return fmt.Errorf("DPoP proof replayed (jti already used) or replay ledger full")
	}
	tm.presenterNonces[key] = iat
	return nil
}

// ConsumePresentedWithDetails is the resource-facing entry point: it verifies
// the grant, the presenter's DPoP proof, then matches and spends one use. The
// Consume methods without a presenter are issuer-internal.
func (tm *TokenMinter) ConsumePresentedWithDetails(token string, req PresentedRequest, action, resource, sessionID string) (*GrantClaims, error) {
	claims, err := tm.Verify(token)
	if err != nil {
		return nil, err
	}
	if claims.SessionID != "" && sessionID != "" && claims.SessionID != sessionID {
		return nil, fmt.Errorf("session mismatch: grant bound to %s, caller presented %s", claims.SessionID, sessionID)
	}
	if _, err := tm.VerifyPresenter(claims, token, req); err != nil {
		return nil, err
	}
	return tm.ConsumeWithDetails(token, action, resource, sessionID)
}

// SignDPoP creates a DPoP proof with key. It exists for tests and tools in
// this module; agents sign with their own enrolled key.
func SignDPoP(key crypto.Signer, method, uri, token string) (string, error) {
	return jose.NewDPoP(key, method, uri, token, time.Now())
}
