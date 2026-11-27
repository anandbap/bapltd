// Package workloadproto defines the signed messages of the managed enforcement
// path (docs/adr/ADR-007 and ADR-008): attestation, credential, grant, proofs,
// revocation status and receipt.
//
// A token is base64url(JSON payload) "." base64url(signature). The signature
// covers the message kind, so a token of one kind never verifies as another.
// The algorithm follows from the verification key, never from the token.
package workloadproto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"bap-controlplane/internal/authority"
)

// Message kinds.
const (
	KindAttestation = "bap.attestation.v1"
	KindCredential  = "bap.credential.v1"
	KindCallProof   = "bap.call-proof.v1"
	KindGrant       = "bap.grant.v1"
	KindWriteProof  = "bap.write-proof.v1"
	KindStatus      = "bap.status.v1"
	KindReceipt     = "bap.receipt.v1"
)

// Purposes of a CallProof.
const (
	PurposeRenew     = "renew"
	PurposeAuthorize = "authorize"
)

// ErrSignature means a token did not verify.
var ErrSignature = errors.New("workload token: verification failed")

// Attestation is what a launcher observed about one run, signed with the
// enrolled host's launcher key.
type Attestation struct {
	HostID         string    `json:"host_id"`
	InstanceID     string    `json:"instance_id"`
	Definition     string    `json:"definition"`
	Version        string    `json:"version"`
	ExecutableHash string    `json:"executable_hash"`
	ProfileDigest  string    `json:"profile_digest"`
	PublicKey      []byte    `json:"public_key"` // PKIX, the instance proof key
	Nonce          string    `json:"nonce"`
	ObservedAt     time.Time `json:"observed_at"`
}

// Credential identifies one live instance. It confers no authority by itself.
type Credential struct {
	Issuer        string    `json:"issuer"`
	InstanceID    string    `json:"instance_id"`
	HostID        string    `json:"host_id"`
	Definition    string    `json:"definition"`
	Version       string    `json:"version"`
	ProfileDigest string    `json:"profile_digest"`
	PublicKey     []byte    `json:"public_key"`
	IssuedAt      time.Time `json:"issued_at"`
	NotAfter      time.Time `json:"not_after"`
}

// CallProof proves possession of the instance key on a call to the issuer.
type CallProof struct {
	InstanceID string    `json:"instance_id"`
	Purpose    string    `json:"purpose"`
	BodyDigest string    `json:"body_digest"`
	Nonce      string    `json:"nonce"`
	IssuedAt   time.Time `json:"issued_at"`
}

// Grant is authority for one scope at one audience, bound to an instance key.
type Grant struct {
	GrantID       string          `json:"grant_id"`
	CorrelationID string          `json:"correlation_id"`
	Issuer        string          `json:"issuer"`
	Audience      string          `json:"audience"`
	PublicKey     []byte          `json:"public_key"`
	Scope         authority.Scope `json:"scope"`
	IssuedAt      time.Time       `json:"issued_at"`
	NotAfter      time.Time       `json:"not_after"`
}

// WriteProof binds one request at a resource to the instance key.
type WriteProof struct {
	GrantDigest    string    `json:"grant_digest"`
	Audience       string    `json:"audience"`
	Operation      string    `json:"operation"`
	Resource       string    `json:"resource"`
	IdempotencyKey string    `json:"idempotency_key"`
	BodyDigest     string    `json:"body_digest"`
	IssuedAt       time.Time `json:"issued_at"`
}

// Status lists everything revoked as of a moment.
type Status struct {
	Issuer           string    `json:"issuer"`
	AsOf             time.Time `json:"as_of"`
	RevokedInstances []string  `json:"revoked_instances"`
	RevokedGrants    []string  `json:"revoked_grants"`
}

// Receipt is the resource's signed record of a committed effect.
type Receipt struct {
	ReceiptID      string    `json:"receipt_id"`
	Audience       string    `json:"audience"`
	GrantID        string    `json:"grant_id"`
	CorrelationID  string    `json:"correlation_id"`
	InstanceID     string    `json:"instance_id"`
	Operation      string    `json:"operation"`
	Resource       string    `json:"resource"`
	IdempotencyKey string    `json:"idempotency_key"`
	RequestDigest  string    `json:"request_digest"`
	Result         string    `json:"result"`
	PolicyVersion  string    `json:"policy_version"`
	CommittedAt    time.Time `json:"committed_at"`
}

// Event is one observation by one component. It carries no keys, tokens other
// than signed receipts, request bodies or prompts.
type Event struct {
	ID            string    `json:"id"`
	Observer      string    `json:"observer"`
	Kind          string    `json:"kind"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	InstanceID    string    `json:"instance_id,omitempty"`
	GrantID       string    `json:"grant_id,omitempty"`
	PolicyVersion string    `json:"policy_version,omitempty"`
	Actor         string    `json:"actor,omitempty"` // delegator or approver
	Reason        string    `json:"reason,omitempty"`
	Receipt       string    `json:"receipt,omitempty"`
	At            time.Time `json:"at"`
}

// Event kinds.
const (
	EventAttested            = "attested"
	EventAttestationRejected = "attestation_rejected"
	EventCallRejected        = "call_rejected"
	EventRenewed             = "renewed"
	EventInstanceEnded       = "instance_ended"
	EventDelegated           = "delegated"
	EventDecision            = "decision"
	EventApproved            = "approved"
	EventGrantIssued         = "grant_issued"
	EventGrantRevoked        = "grant_revoked"
	EventAdmitted            = "admitted"
	EventDenied              = "denied"
	EventCommitted           = "committed"
	EventFailed              = "failed"
)

var encoding = base64.RawURLEncoding.Strict()

// Sign serializes value and signs it as the given kind.
func Sign(signer crypto.Signer, kind string, value any) (string, error) {
	if _, err := MarshalPublicKey(signer.Public()); err != nil {
		return "", err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	body := encoding.EncodeToString(payload)
	message := []byte(kind + "." + body)
	options := crypto.Hash(0)
	if _, isECDSA := signer.Public().(*ecdsa.PublicKey); isECDSA {
		digest := sha256.Sum256(message)
		message, options = digest[:], crypto.SHA256
	}
	signature, err := signer.Sign(rand.Reader, message, options)
	if err != nil {
		return "", err
	}
	return body + "." + encoding.EncodeToString(signature), nil
}

// Open verifies a token of the given kind and decodes it into out.
func Open(public crypto.PublicKey, kind, token string, out any) error {
	body, encoded, found := strings.Cut(token, ".")
	if !found {
		return ErrSignature
	}
	signature, err := encoding.DecodeString(encoded)
	if err != nil {
		return ErrSignature
	}
	message := []byte(kind + "." + body)
	valid := false
	switch key := public.(type) {
	case ed25519.PublicKey:
		valid = len(key) == ed25519.PublicKeySize && ed25519.Verify(key, message, signature)
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(message)
		valid = key != nil && key.Curve == elliptic.P256() && ecdsa.VerifyASN1(key, digest[:], signature)
	}
	if !valid {
		return ErrSignature
	}
	return decode(body, out)
}

// Unverified decodes a payload without checking it. Use it only to choose the
// key that Open will then verify with.
func Unverified(token string, out any) error {
	body, _, found := strings.Cut(token, ".")
	if !found {
		return ErrSignature
	}
	return decode(body, out)
}

func decode(body string, out any) error {
	payload, err := encoding.DecodeString(body)
	if err != nil {
		return ErrSignature
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}

// MarshalPublicKey encodes an Ed25519 or P-256 public key. P-256 is accepted
// because platform hardware key stores commonly offer it and not Ed25519.
func MarshalPublicKey(public crypto.PublicKey) ([]byte, error) {
	switch key := public.(type) {
	case ed25519.PublicKey:
		return x509.MarshalPKIXPublicKey(key)
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			return x509.MarshalPKIXPublicKey(key)
		}
	}
	return nil, fmt.Errorf("unsupported key type %T", public)
}

// ParsePublicKey decodes a key produced by MarshalPublicKey.
func ParsePublicKey(encoded []byte) (crypto.PublicKey, error) {
	public, err := x509.ParsePKIXPublicKey(encoded)
	if err != nil {
		return nil, err
	}
	if _, err := MarshalPublicKey(public); err != nil {
		return nil, err
	}
	return public, nil
}

// Digest is the canonical content digest.
func Digest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewID returns a random identifier with the given prefix.
func NewID(prefix string) string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic("workloadproto: no randomness: " + err.Error())
	}
	return prefix + "-" + hex.EncodeToString(raw)
}
