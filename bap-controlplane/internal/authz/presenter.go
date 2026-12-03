package authz

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PresenterProof binds a fresh resource request to the enrolled instance key.
// The wire format is base64url(JSON) + "." + base64url(Ed25519 signature),
// signed over "bap.presenter.v1." + the encoded JSON. No caller-supplied key
// is trusted: the verification key comes from the issuer-signed grant.
type PresenterProof struct {
	GrantDigest   string `json:"grant_digest"`
	InstanceID    string `json:"instance_id"`
	Action        string `json:"action"`
	Resource      string `json:"resource"`
	SessionID     string `json:"session_id"`
	RequestDigest string `json:"request_digest"`
	Nonce         string `json:"nonce"`
	IssuedAt      int64  `json:"issued_at"`
}

func SignPresenterProof(key ed25519.PrivateKey, token, instanceID, action, resource, sessionID, digest, nonce string) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid presenter signing key")
	}
	hash := sha256.Sum256([]byte(token))
	p := PresenterProof{"sha256:" + hex.EncodeToString(hash[:]), instanceID, action, resource, sessionID, digest, nonce, time.Now().Unix()}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(key, []byte("bap.presenter.v1."+body))
	return body + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ConsumePresentedWithDetails is the resource-facing entry point. The older
// Consume methods are issuer-internal operations, never presenter authentication.
func (tm *TokenMinter) ConsumePresentedWithDetails(token, proof, action, resource, sessionID, digest string) (*GrantClaims, error) {
	claims, err := tm.Verify(token)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.Strict().DecodeString(claims.PresenterKey)
	if err != nil || len(key) != ed25519.PublicKeySize || claims.InstanceID == "" {
		return nil, fmt.Errorf("presenter key missing; enroll an instance proof key before resource access")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 2 || len(proof) > 16384 {
		return nil, fmt.Errorf("presenter proof required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte("bap.presenter.v1."+parts[0]), sig) {
		return nil, fmt.Errorf("presenter signature mismatch")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid presenter payload")
	}
	var p PresenterProof
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("invalid presenter payload")
	}
	hash := sha256.Sum256([]byte(token))
	if p.GrantDigest != "sha256:"+hex.EncodeToString(hash[:]) || p.InstanceID != claims.InstanceID ||
		p.Action != action || p.Resource != resource || p.SessionID != sessionID || p.RequestDigest != digest ||
		(claims.SessionID != "" && claims.SessionID != sessionID) {
		return nil, fmt.Errorf("presenter proof does not match this grant and request")
	}
	now := time.Now().Unix()
	if p.IssuedAt < now-60 || p.IssuedAt > now+5 || len(p.Nonce) < 16 || len(p.Nonce) > 128 {
		return nil, fmt.Errorf("presenter proof is stale or has an invalid nonce")
	}
	tm.mu.Lock()
	if now-tm.presenterLastPrune >= 5 {
		for nonce, issued := range tm.presenterNonces {
			if issued < now-60 {
				delete(tm.presenterNonces, nonce)
			}
		}
		tm.presenterLastPrune = now
	}
	nonce := claims.InstanceID + "\x00" + p.Nonce
	_, used := tm.presenterNonces[nonce]
	if used || len(tm.presenterNonces) >= 100000 {
		tm.mu.Unlock()
		return nil, fmt.Errorf("presenter proof replayed or replay ledger full")
	}
	tm.presenterNonces[nonce] = p.IssuedAt
	tm.mu.Unlock()
	return tm.ConsumeWithDetails(token, action, resource, sessionID)
}
