package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"bap-controlplane/internal/passkey"
	"bap-layers"
)

type SyncDirective string

const (
	DirectiveCurrent        SyncDirective = "CURRENT"
	DirectiveUpdateRequired SyncDirective = "UPDATE_REQUIRED"
	DirectiveKillSwitch     SyncDirective = "KILL_SWITCH"
)

type Bundle struct {
	ValidUntil            string `json:"valid_until,omitempty"`
	Version               uint64 `json:"version"`
	Digest                string `json:"digest"`
	Signature             string `json:"signature,omitempty"`
	PolicyCedar           string `json:"policy_cedar"`
	SchemaJSON            string `json:"schema_json,omitempty"`
	KillSwitch            bool   `json:"kill_switch"`
	StrictToolEnforcement bool   `json:"strict_tool_enforcement"`    // Tier 2 tool enforcement (Default: false)
	EnforcementTier       string `json:"enforcement_tier,omitempty"` // "tier_1_standard" (default) or "tier_2_strict"
	UpdatedAt             string `json:"updated_at"`

	// ZSPReadExempt lets plain read-only inspection inside the workspace run without a task
	// grant. Credentials, outside-workspace targets and mutations are never covered.
	ZSPReadExempt bool `json:"zsp_read_exempt"`

	// PromptCapture is the administrator's prompt-reporting policy for the fleet. Empty means
	// PromptCaptureRequired (the default: prompts are always reported). Only "user_controlled" lets a
	// user opt out locally; "off" withholds prompt text everywhere. Part of the signed payload, and
	// omitted from it when empty so existing signatures keep verifying.
	PromptCapture string `json:"prompt_capture,omitempty"`

	// PermissionTiers are the denied commands ("cmd.<program>" -> "deny"). Signed, omitted when empty.
	PermissionTiers map[string]string `json:"permission_tiers,omitempty"`

	// SensitivePaths are files a person approves before an agent changes them. Signed, omitted when empty.
	SensitivePaths []string `json:"sensitive_paths,omitempty"`

	// ApproverKeys are the passkeys of the person this bundle was issued to. Signed, omitted when empty.
	ApproverKeys []passkey.Key `json:"approver_keys,omitempty"`

	// Asset-scoped Ed25519 signature (see CanonicalBundlePayload). Filled per sync response.
	AssetID          string `json:"asset_id,omitempty"`
	SigAlg           string `json:"sig_alg,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	SignatureEd25519 string `json:"signature_ed25519,omitempty"`

	// KeyChain lets a client pinned to an older key follow a rotation: each link is signed by
	// the previous key (see Signer.Chain). Self-authenticating, so not part of the bundle signature.
	KeyChain []RotationLink `json:"key_chain,omitempty"`
}

type SyncRequest struct {
	SyncNonce           string `json:"sync_nonce,omitempty"`
	SupportsPolicyLease bool   `json:"supports_policy_lease,omitempty"`
	AssetID             string `json:"asset_id,omitempty"` // workstation anchor / device ID the rules apply to
	AgentID             string `json:"agent_id"`
	InstalledVersion    uint64 `json:"installed_version"`
	InstalledDigest     string `json:"installed_digest"`
	InstalledKeyID      string `json:"installed_key_id,omitempty"`
	InstalledAssetID    string `json:"installed_asset_id,omitempty"`
	AgentVersion        string `json:"agent_version,omitempty"`
	// User is who the workstation credential names; never read from the request body.
	User string `json:"-"`
}

type SyncResponse struct {
	SyncSignature  string        `json:"sync_signature,omitempty"`
	Directive      SyncDirective `json:"directive"`
	Bundle         *Bundle       `json:"bundle,omitempty"`
	ServerVersion  string        `json:"server_version,omitempty"`
	MinEdgeVersion string        `json:"min_edge_version,omitempty"`
	Message        string        `json:"message,omitempty"`
	// Gateway is the administrator's gateway (see gateway.go). Absent when none is set.
	Gateway *Gateway `json:"gateway,omitempty"`
	// Layers are the signed Realm and Enclave layers for this machine (see layers.go).
	Layers *layers.Bundle `json:"layers,omitempty"`
}

type Store struct {
	maxPolicyAge time.Duration
	mu           sync.RWMutex
	signingKey   []byte
	signer       *Signer
	bundle       Bundle

	assetOverrides map[string]AssetOverride
	enrolledAssets map[string]string // enrolled workstation instance id -> asset id
	settingsPath   string

	writeApproval  *WriteApprovalSettings // nil means the defaults
	grantRules     *GrantRules            // nil means not enforced
	agentApprovals map[string]AgentApproval
	agentRoles     map[string]AgentRole
	grantDecider   *compiledGrantRules // grantRules compiled to Cedar; rebuilt when they change

	trustedPlaces []string // folders whose approved, protected code gets an enterprise identity

	approverKeys func(user string) []passkey.Key // the passkeys sent in a person's bundle

	history []PastPolicy // oldest first
}

// SetSigner enables asset-scoped Ed25519 signing of every sync response.
func (s *Store) SetSigner(sg *Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signer = sg
}

// Signer returns the active policy signer (nil when signing is not configured).
func (s *Store) Signer() *Signer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signer
}

// signedFor returns a copy of b stamped and signed for one asset. Caller holds s.mu.
func (s *Store) signedFor(b Bundle, assetID string) Bundle {
	if s.signer == nil {
		return b
	}
	b.AssetID = assetID
	b.SigAlg = SigAlgEd25519
	b.KeyID = s.signer.KeyID()
	if s.maxPolicyAge > 0 {
		b.ValidUntil = time.Now().UTC().Add(s.maxPolicyAge).Format(time.RFC3339)
	}
	b.SignatureEd25519 = s.signer.Sign(CanonicalBundlePayload(b, assetID))
	b.KeyChain = s.signer.Chain()
	return b
}

// SignBundle computes an HMAC-SHA256 signature over version:digest:kill_switch
func SignBundle(version uint64, digest string, killSwitch bool, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	payload := fmt.Sprintf("bap-policy-v1:%d:%s:%t", version, digest, killSwitch)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature validates a bundle's signature
func VerifySignature(version uint64, digest string, killSwitch bool, signature string, key []byte) bool {
	if len(key) == 0 {
		return true
	}
	if signature == "" {
		return false
	}
	expected := SignBundle(version, digest, killSwitch, key)
	return hmac.Equal([]byte(signature), []byte(expected))
}

func NewStore(initialCedar, initialSchema string) *Store {
	return NewStoreWithKey(initialCedar, initialSchema, nil)
}

func NewStoreWithKey(initialCedar, initialSchema string, signingKey []byte) *Store {
	s := &Store{
		signingKey: signingKey,
	}
	s.Update(initialCedar, initialSchema, false)
	return s
}

func (s *Store) SetSigningKey(key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signingKey = key
	if s.bundle.Digest != "" {
		s.bundle.Signature = SignBundle(s.bundle.Version, s.bundle.Digest, s.bundle.KillSwitch, s.signingKey)
	}
}

func (s *Store) Update(cedarCode, schema string, killSwitch bool) Bundle {
	s.mu.Lock()
	defer s.mu.Unlock()
	bundle := s.updateLocked(cedarCode, schema, killSwitch)
	s.recordLocked("", "", time.Now())
	return bundle
}

// UpdateIfVersion prevents an editor from overwriting a newer policy or freeze decision.
func (s *Store) UpdateIfVersion(cedarCode, schema string, killSwitch bool, expected uint64) (Bundle, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle.Version != expected {
		return s.bundle, false
	}
	bundle := s.updateLocked(cedarCode, schema, killSwitch)
	s.recordLocked("", "", time.Now())
	return bundle, true
}

func (s *Store) updateLocked(cedarCode, schema string, killSwitch bool) Bundle {
	hasher := sha256.New()
	hasher.Write([]byte(cedarCode))
	if schema != "" {
		hasher.Write([]byte(schema))
	}
	digest := hex.EncodeToString(hasher.Sum(nil))

	newVersion := s.bundle.Version + 1
	if s.bundle.Version == 0 {
		newVersion = 1
	}

	strict := s.bundle.StrictToolEnforcement
	tier := s.bundle.EnforcementTier
	if tier == "" {
		if strict {
			tier = "tier_2_strict"
		} else {
			tier = "tier_1_standard"
		}
	}

	sig := SignBundle(newVersion, digest, killSwitch, s.signingKey)

	// Developers must be able to have the agent read their own project, so read-only
	// inspection is exempt from task grants by default; an admin can turn that off.
	readExempt := true
	if s.bundle.Version != 0 {
		readExempt = s.bundle.ZSPReadExempt
	}

	s.bundle = Bundle{
		ZSPReadExempt:         readExempt,
		PromptCapture:         s.bundle.PromptCapture,
		PermissionTiers:       s.bundle.PermissionTiers,
		SensitivePaths:        s.bundle.SensitivePaths,
		Version:               newVersion,
		Digest:                digest,
		Signature:             sig,
		PolicyCedar:           cedarCode,
		SchemaJSON:            schema,
		KillSwitch:            killSwitch,
		StrictToolEnforcement: strict,
		EnforcementTier:       tier,
		UpdatedAt:             time.Now().UTC().Format(time.RFC3339),
	}
	_ = s.saveSettingsLocked()
	return s.bundle
}

func (s *Store) SetKillSwitch(killSwitch bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle.KillSwitch == killSwitch {
		return
	}
	s.bundle.KillSwitch = killSwitch
	s.bundle.Version++
	s.bundle.Signature = SignBundle(s.bundle.Version, s.bundle.Digest, s.bundle.KillSwitch, s.signingKey)
	s.bundle.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.saveSettingsLocked() // keep the persisted version counter monotonic across restarts
}

func (s *Store) SetStrictToolEnforcement(strict bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle.StrictToolEnforcement = strict
	if strict {
		s.bundle.EnforcementTier = "tier_2_strict"
	} else {
		s.bundle.EnforcementTier = "tier_1_standard"
	}
	s.bundle.Version++
	s.bundle.Signature = SignBundle(s.bundle.Version, s.bundle.Digest, s.bundle.KillSwitch, s.signingKey)
	s.bundle.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.saveSettingsLocked()
}

func (s *Store) IsStrictToolEnforcement() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundle.StrictToolEnforcement
}

func (s *Store) GetBundle() Bundle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundle
}

func (s *Store) Sync(req SyncRequest) (response SyncResponse) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	defer func() {
		if s.signer != nil && req.SyncNonce != "" && response.Bundle != nil {
			response.SyncSignature = s.signer.Sign(SyncProofPayload(req.SyncNonce, string(response.Directive), response.Bundle.SignatureEd25519))
		}
	}()

	if s.bundle.KillSwitch {
		signed := s.signedFor(s.withApprovers(s.applyAssetOverride(s.bundle, req.AssetID), req.User), req.AssetID)
		return SyncResponse{
			Directive: DirectiveKillSwitch,
			Bundle:    &signed,
		}
	}

	// Machine-scoped overrides win over the fleet default (keyed by hardware asset id).
	target := s.applyAssetOverride(s.bundle, req.AssetID)

	// A client is only "current" when it already holds this exact version, digest AND a
	// signed copy for its own asset (a stored copy signed for another asset is not current).
	// Passkeys change without the version changing, so a sync that carries them always sends the bundle.
	if s.maxPolicyAge == 0 && !s.sendsApproverKeys(req.User) && req.InstalledVersion == target.Version && req.InstalledDigest == target.Digest &&
		(s.signer == nil || (req.InstalledKeyID == s.signer.KeyID() && req.InstalledAssetID == req.AssetID)) {
		return SyncResponse{Directive: DirectiveCurrent}
	}

	signed := s.signedFor(s.withApprovers(target, req.User), req.AssetID)
	return SyncResponse{
		Directive: DirectiveUpdateRequired,
		Bundle:    &signed,
	}
}

// SyncProofPayload binds this freshly requested response to its exact signed bundle.
// A stored bundle signature alone proves origin, not that the server still wants it applied.
func SyncProofPayload(nonce, directive, bundleSignature string) []byte {
	data, _ := json.Marshal([]string{"bap-policy-sync-v1", nonce, directive, bundleSignature})
	return data
}
