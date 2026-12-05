package main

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

// This is the resource-side wire contract of authz.PresenterProof. Offline
// grants are single-use; markOfflineGrantUsed provides their replay ledger.
type presenterProof struct {
	GrantDigest   string `json:"grant_digest"`
	InstanceID    string `json:"instance_id"`
	Action        string `json:"action"`
	Resource      string `json:"resource"`
	SessionID     string `json:"session_id"`
	RequestDigest string `json:"request_digest"`
	Nonce         string `json:"nonce"`
	IssuedAt      int64  `json:"issued_at"`
}

func verifyOfflinePresenter(claims *TokenClaims, token, proof, action, resource, sessionID, digest string) error {
	key, err := base64.StdEncoding.Strict().DecodeString(claims.PresenterKey)
	if err != nil || len(key) != ed25519.PublicKeySize || claims.InstanceID == "" {
		return fmt.Errorf("presenter key missing; re-enroll with an instance proof key")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 2 || len(proof) > 16384 {
		return fmt.Errorf("presenter proof required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte("bap.presenter.v1."+parts[0]), sig) {
		return fmt.Errorf("presenter signature mismatch")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("invalid presenter payload")
	}
	var p presenterProof
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("invalid presenter payload")
	}
	hash := sha256.Sum256([]byte(token))
	if p.GrantDigest != "sha256:"+hex.EncodeToString(hash[:]) || p.InstanceID != claims.InstanceID ||
		p.Action != action || p.Resource != resource || p.SessionID != sessionID || p.RequestDigest != digest ||
		(claims.SessionID != "" && claims.SessionID != sessionID) {
		return fmt.Errorf("presenter proof does not match this grant and request")
	}
	now := time.Now().Unix()
	if p.IssuedAt < now-60 || p.IssuedAt > now+5 || len(p.Nonce) < 16 || len(p.Nonce) > 128 {
		return fmt.Errorf("presenter proof is stale or has an invalid nonce")
	}
	return nil
}
