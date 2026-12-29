package policystore

import (
	"bap-edge/internal/authz"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/passkey"
	"bap-edge/internal/state"
	"bap-edge/pkg/version"
	"bap-layers"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// profileHome is state.ProfileHome, for functions whose local "state" hides the package.
var profileHome = state.ProfileHome

var (
	ErrKillSwitchActive = errors.New("emergency kill-switch is active; all executions are blocked")
	ErrRollbackRejected = errors.New("policy rollback rejected: incoming version is older than cached version")
	ErrDigestMismatch   = errors.New("policy bundle integrity violation: rules digest does not match content")
	ErrNoPolicyFound    = errors.New("no policy found in cache or local search paths")
)

// ProgramException is one program an administrator lets run without approval (signed). Field order
// is part of the signed bytes: keep in sync with bap-controlplane/internal/policy.ProgramException.
type ProgramException struct {
	ID        string   `json:"id"`
	Program   string   `json:"program"`
	SHA256    string   `json:"sha256"`
	Args      []string `json:"args,omitempty"`
	Owner     string   `json:"owner"`
	Reason    string   `json:"reason"`
	ExpiresAt string   `json:"expires_at"`
}

type Bundle struct {
	ValidUntil            string `json:"valid_until,omitempty"`
	Version               uint64 `json:"version"`
	Digest                string `json:"digest"`
	Signature             string `json:"signature,omitempty"`
	PolicyCedar           string `json:"policy_cedar"`
	SchemaJSON            string `json:"schema_json,omitempty"`
	KillSwitch            bool   `json:"kill_switch"`
	StrictToolEnforcement bool   `json:"strict_tool_enforcement"`
	EnforcementTier       string `json:"enforcement_tier,omitempty"`
	UpdatedAt             string `json:"updated_at"`

	// Control-plane-managed enforcement setting (signed): plain read-only inspection inside
	// the workspace needs no task grant.
	ZSPReadExempt bool `json:"zsp_read_exempt"`

	// Administrator-owned prompt-reporting mode (signed): "" = required (default), "user_controlled", "off".
	PromptCapture string `json:"prompt_capture,omitempty"`

	// Canonical effects an administrator approved for THIS machine from a recommendation (signed).
	ApprovedEffects []string `json:"approved_effects,omitempty"`

	// Administrator-set permission toggles (toggle id -> allow|approve|deny), signed.
	PermissionTiers map[string]string `json:"permission_tiers,omitempty"`

	// Administrator-set program exceptions, signed.
	ProgramExceptions []ProgramException `json:"program_exceptions,omitempty"`

	// Administrator-listed files a person approves before an agent changes them, signed.
	SensitivePaths []string `json:"sensitive_paths,omitempty"`

	// How a person approves ("" is a typed code) and, in passkey mode, their passkeys. Signed.
	ApprovalMode string        `json:"approval_mode,omitempty"`
	ApproverKeys []passkey.Key `json:"approver_keys,omitempty"`

	// Asset-scoped Ed25519 signature over all of the above (see trust.go).
	AssetID          string `json:"asset_id,omitempty"`
	SigAlg           string `json:"sig_alg,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	SignatureEd25519 string `json:"signature_ed25519,omitempty"`

	// KeyChain: rotation links (each signed by the previous key) leading to KeyID.
	KeyChain []rotationLink `json:"key_chain,omitempty"`
}

type PolicyState struct {
	ValidUntil            string    `json:"valid_until,omitempty"`
	Version               uint64    `json:"version"`
	Digest                string    `json:"digest"`
	Signature             string    `json:"signature,omitempty"`
	KillSwitch            bool      `json:"kill_switch"`
	StrictToolEnforcement bool      `json:"strict_tool_enforcement"`
	EnforcementTier       string    `json:"enforcement_tier,omitempty"`
	LastSync              time.Time `json:"last_sync"`

	UpdatedAt        string `json:"updated_at,omitempty"`
	ZSPReadExempt    bool   `json:"zsp_read_exempt"`
	PromptCapture    string `json:"prompt_capture,omitempty"`
	AssetID          string `json:"asset_id,omitempty"`
	SigAlg           string `json:"sig_alg,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	SignatureEd25519 string `json:"signature_ed25519,omitempty"`

	ApprovedEffects []string `json:"approved_effects,omitempty"`

	PermissionTiers map[string]string `json:"permission_tiers,omitempty"`

	ProgramExceptions []ProgramException `json:"program_exceptions,omitempty"`

	SensitivePaths []string `json:"sensitive_paths,omitempty"`

	ApprovalMode string        `json:"approval_mode,omitempty"`
	ApproverKeys []passkey.Key `json:"approver_keys,omitempty"`
}

// asBundle rebuilds the signed fields of a cached state for verification.
func (st PolicyState) asBundle() Bundle {
	return Bundle{
		ValidUntil: st.ValidUntil,
		Version:    st.Version, Digest: st.Digest, KillSwitch: st.KillSwitch,
		StrictToolEnforcement: st.StrictToolEnforcement, EnforcementTier: st.EnforcementTier,
		UpdatedAt: st.UpdatedAt, ZSPReadExempt: st.ZSPReadExempt, PromptCapture: st.PromptCapture, ApprovedEffects: st.ApprovedEffects, PermissionTiers: st.PermissionTiers, ProgramExceptions: st.ProgramExceptions, SensitivePaths: st.SensitivePaths, ApprovalMode: st.ApprovalMode, ApproverKeys: st.ApproverKeys,
		AssetID: st.AssetID, SigAlg: st.SigAlg, KeyID: st.KeyID, SignatureEd25519: st.SignatureEd25519,
	}
}

type SyncResponse struct {
	SyncSignature  string  `json:"sync_signature,omitempty"`
	Directive      string  `json:"directive"`
	Bundle         *Bundle `json:"bundle,omitempty"`
	ServerVersion  string  `json:"server_version,omitempty"`
	MinEdgeVersion string  `json:"min_edge_version,omitempty"`
	Message        string  `json:"message,omitempty"`
	// DangerGrants are the loosening options an administrator switched on for THIS machine. Each is
	// signed on its own, bound to the machine, the control plane's domain and key, and short-lived.
	DangerGrants []DangerGrant `json:"danger_grants,omitempty"`
	Gateway      *Gateway      `json:"gateway,omitempty"`
	// Layers are the signed Realm and Enclave layers for this machine (see layers.go).
	Layers *layers.Bundle `json:"layers,omitempty"`
}

type Store struct {
	directory  string
	signingKey []byte
	assetID    string
	authToken  string
}

// SetAuthToken makes this store authenticate its syncs with an explicit enrollment credential
// instead of looking one up at the default location. Enrollment uses it: `register --config <path>`
// saves credentials somewhere else, and an unauthenticated sync would be issued a bundle for no
// asset, which a freshly pinned machine rightly rejects.
func (s *Store) SetAuthToken(tok string) { s.authToken = tok }

func (s *Store) credential() string {
	if s.authToken != "" {
		return s.authToken
	}
	return currentCredential()
}

// SetAssetID overrides the machine identity the store binds signed policy to (tests).
func (s *Store) SetAssetID(id string) { s.assetID = id }

// AssetID is the machine identity this store's signed rules must be issued for: the asset bound
// by the authenticated enrollment (recorded in the pin), else the hardware-derived id.
func (s *Store) AssetID() string {
	if s.assetID != "" {
		return s.assetID
	}
	if pin, ok := s.LoadPin(); ok {
		return pin.AssetID // "" for machines pinned by first contact: they receive fleet bundles
	}
	return ResolveAssetID()
}

// requestAssetID is what this machine reports to the control plane (used at enrollment and for
// legacy binding); the control plane derives the authoritative asset from the credential.
func (s *Store) requestAssetID() string {
	if s.assetID != "" {
		return s.assetID
	}
	return ResolveAssetID()
}

// DefaultPolicyDir returns the cached policy directory in .bapstate/policy.
func DefaultPolicyDir() string {
	return state.PolicyDir()
}

func New(dir string) *Store {
	if dir == "" {
		dir = DefaultPolicyDir()
	}
	_ = os.MkdirAll(dir, 0700)
	return &Store{directory: dir}
}

func (s *Store) Directory() string {
	return s.directory
}

func (s *Store) SetSigningKey(key []byte) {
	s.signingKey = key
}

// VerifyBundleSignature validates that the bundle's signature matches the expected HMAC-SHA256 signature
func VerifyBundleSignature(version uint64, digest string, killSwitch bool, signature string, key []byte) bool {
	if len(key) == 0 {
		return true // Unmanaged or dev mode
	}
	if signature == "" {
		return false
	}
	mac := hmac.New(sha256.New, key)
	payload := fmt.Sprintf("bap-policy-v1:%d:%s:%t", version, digest, killSwitch)
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(signature), []byte(expected))
}

// ComputeDigest computes SHA-256 over cedarCode + schemaJSON
func ComputeDigest(cedarCode, schemaJSON string) string {
	return authz.ComputePolicyDigest(cedarCode, schemaJSON)
}

// Accept stores and atomically updates the local policy cache
func (s *Store) Accept(bundle Bundle) error {
	return s.accept(bundle, false)
}

// Only live sync can supply fresh server authority. Local/cache callers always retain
// rollback protection, even when they possess an old, legitimately signed bundle.
func (s *Store) accept(bundle Bundle, liveAuthority bool) error {
	computed := ComputeDigest(bundle.PolicyCedar, bundle.SchemaJSON)
	if bundle.Digest != "" && bundle.Digest != computed {
		return fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, bundle.Digest, computed)
	}

	if len(s.signingKey) > 0 && !VerifyBundleSignature(bundle.Version, computed, bundle.KillSwitch, bundle.Signature, s.signingKey) {
		return fmt.Errorf("%w: policy bundle cryptographic signature verification failed (forged or unauthenticated bundle)", ErrDigestMismatch)
	}

	// Managed machine (a control-plane key is pinned): only a bundle signed by that key,
	// for THIS asset, covering every enforcement flag, may change the rules.
	if pin, managed := s.LoadPin(); managed {
		// Follow an authorised key rotation (chain signed by the key we already trust).
		if np, moved := s.followRotation(pin, bundle); moved {
			pin = np
		}
		// Machines pinned by first contact before enrollment binding existed adopt their asset on the
		// first authenticated sync, but only for a bundle that verifies under the key they pinned.
		if pin.AssetID == "" && s.assetID == "" && bundle.AssetID != "" && s.credential() != "" &&
			verifyBundleAgainstPin(pin, bundle.AssetID, bundle, computed) == nil {
			pin.AssetID = bundle.AssetID
			_ = s.writePin(pin)
		}
		if err := verifyBundleAgainstPin(pin, s.AssetID(), bundle, computed); err != nil {
			return err
		}
	}

	// Rollback protection only counts a cached version that itself verifies. A tampered state
	// (for example one whose version was bumped to block re-issue) must not be able to veto
	// the control plane's signed correction.
	current, err := s.LoadState()
	if err == nil && current.Version > 0 && s.cachedStateVerifies(current) {
		if bundle.Version < current.Version && !liveAuthority {
			return fmt.Errorf("%w (incoming=%d, cached=%d); cached policy was not replaced. Server-directed downgrades require a fresh signed sync proof: upgrade the control plane and client, then retry sync; do not delete the cache or trust pin", ErrRollbackRejected, bundle.Version, current.Version)
		}
	}

	// Write policy.cedar
	cedarPath := filepath.Join(s.directory, "policy.cedar")
	if err := writeCacheFile(cedarPath, []byte(bundle.PolicyCedar)); err != nil {
		return fmt.Errorf("failed to write cached policy.cedar: %w", err)
	}

	// Write schema.json if present
	schemaPath := filepath.Join(s.directory, "schema.json")
	if bundle.SchemaJSON != "" {
		if err := writeCacheFile(schemaPath, []byte(bundle.SchemaJSON)); err != nil {
			return fmt.Errorf("failed to write cached schema.json: %w", err)
		}
	}

	state := PolicyState{
		ValidUntil:            bundle.ValidUntil,
		Version:               bundle.Version,
		Digest:                computed,
		Signature:             bundle.Signature,
		KillSwitch:            bundle.KillSwitch,
		StrictToolEnforcement: bundle.StrictToolEnforcement,
		EnforcementTier:       bundle.EnforcementTier,
		LastSync:              time.Now().UTC(),
		UpdatedAt:             bundle.UpdatedAt,
		ZSPReadExempt:         bundle.ZSPReadExempt,
		PromptCapture:         bundle.PromptCapture,
		ApprovedEffects:       bundle.ApprovedEffects,
		PermissionTiers:       bundle.PermissionTiers,
		ProgramExceptions:     bundle.ProgramExceptions,
		SensitivePaths:        bundle.SensitivePaths,
		ApprovalMode:          bundle.ApprovalMode,
		ApproverKeys:          bundle.ApproverKeys,
		AssetID:               bundle.AssetID,
		SigAlg:                bundle.SigAlg,
		KeyID:                 bundle.KeyID,
		SignatureEd25519:      bundle.SignatureEd25519,
	}

	stateData, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	statePath := filepath.Join(s.directory, "policy-state.json")
	if err := writeCacheFile(statePath, stateData); err != nil {
		return err
	}
	// The signed record lives in its own file. Older bapedge builds (and other components) rewrite
	// policy-state.json with a struct that has no signature fields; keeping the signature there
	// would make every mixed-version machine fail verification.
	if state.SigAlg != "" {
		return s.writeSignedRecord(state)
	}
	return nil
}

func (s *Store) signedPath() string { return filepath.Join(s.directory, "policy-signed.json") }

func (s *Store) writeSignedRecord(st PolicyState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeCacheFile(s.signedPath(), data)
}

// Publish complete files and use unique staging names: a daemon, watcher and
// short-lived broker may sync concurrently. Never truncate a live policy file.
var cachePublishMu sync.Mutex

func writeCacheFile(path string, data []byte) error {
	cachePublishMu.Lock()
	defer cachePublishMu.Unlock()
	f, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	for attempt := 0; attempt < 40; attempt++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * time.Millisecond)
	}
	return err
}

// Windows may deny an open briefly while a completed file is being replaced.
// Retry sharing/lock violations only; absent files and actual access denials
// retain their normal fail-closed behavior without adding latency.
func readCacheFile(path string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, err := os.ReadFile(path)
		if err == nil || attempt >= 9 || runtime.GOOS != "windows" ||
			(!errors.Is(err, syscall.Errno(32)) && !errors.Is(err, syscall.Errno(33))) {
			return data, err
		}
		time.Sleep(time.Duration(attempt+1) * time.Millisecond)
	}
}

// LoadState returns the cached policy state. When a signed record exists it is authoritative for
// every enforcement field (the legacy policy-state.json is only consulted for LastSync), so a
// rewrite of the legacy file by an older build can neither break nor change signed rules.
func (s *Store) LoadState() (PolicyState, error) {
	statePath := filepath.Join(s.directory, "policy-state.json")
	data, legacyErr := readCacheFile(statePath)
	var state PolicyState
	if legacyErr == nil {
		if err := json.Unmarshal(data, &state); err != nil {
			legacyErr = err
		}
	}
	if !s.Managed() {
		// Unmanaged (no pinned key): legacy semantics, nothing is signed.
		if legacyErr != nil {
			return PolicyState{}, legacyErr
		}
		return state, nil
	}
	if sdata, err := readCacheFile(s.signedPath()); err == nil {
		var signed PolicyState
		if json.Unmarshal(sdata, &signed) == nil {
			if legacyErr == nil && state.LastSync.After(signed.LastSync) {
				signed.LastSync = state.LastSync
			}
			return signed, nil
		}
		return PolicyState{}, fmt.Errorf("signed policy record is unreadable")
	}
	if legacyErr != nil {
		return PolicyState{}, legacyErr
	}
	return state, nil
}

// UnverifiedPolicyPath returns a local policy file WITHOUT verifying or caching anything. It exists
// only for the human-activated developer override: while someone is repairing BAP itself, an
// integrity failure must not lock them out of the tool they are fixing. Callers must not trust the
// result as signed rules, must not Accept() it, and must surface it as degraded/unverified.
func (s *Store) UnverifiedPolicyPath() string {
	cached := filepath.Join(s.directory, "policy.cedar")
	if data, err := os.ReadFile(cached); err == nil && len(data) > 0 {
		return cached
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "policy.cedar"))
	}
	if home, err := state.ProfileHome(); err == nil {
		candidates = append(candidates, filepath.Join(home, "bin", "policy.cedar"), filepath.Join(home, ".local", "bin", "policy.cedar"))
	}
	candidates = append(candidates, "policy.cedar", filepath.Join("bap-edge", "policy.cedar"), filepath.Join("..", "policy.cedar"))
	if ws := authz.GetWorkspaceRoot(); ws != "" {
		candidates = append(candidates, filepath.Join(ws, "policy.cedar"), filepath.Join(ws, "bap-edge", "policy.cedar"))
	}
	for _, c := range candidates {
		if data, err := os.ReadFile(c); err == nil && len(data) > 0 {
			return c
		}
	}
	return ""
}

// Current returns the cached policy path and verifies kill-switch is not active
// and cryptographic SHA-256 digest integrity is intact.
// If the cache directory is uninitialized, it falls back to checking local search paths.
func (s *Store) Current() (string, string, PolicyState, error) {
	state, err := s.LoadState()
	pin, managed := s.LoadPin()
	if managed && err != nil {
		// A machine that has been enrolled must always have signed state. Deleting it must not
		// downgrade the machine to an unsigned local policy file.
		return "", "", PolicyState{}, fmt.Errorf("%w: signed policy state is missing or unreadable (%v)", ErrPolicyTampered, err)
	}
	if err == nil {
		if managed {
			if vErr := verifyBundleAgainstPin(pin, s.AssetID(), state.asBundle(), state.Digest); vErr != nil {
				return "", "", state, vErr
			}
		}
		if state.KillSwitch {
			return "", "", state, ErrKillSwitchActive
		}
		if managed && state.ValidUntil != "" {
			expires, err := time.Parse(time.RFC3339, state.ValidUntil)
			if err != nil || !time.Now().Before(expires) {
				return "", "", state, ErrPolicyExpired
			}
		}

		cedarPath := filepath.Join(s.directory, "policy.cedar")
		if data, err := readCacheFile(cedarPath); err == nil {
			schemaPath := filepath.Join(s.directory, "schema.json")
			var schemaData []byte
			if sData, sErr := readCacheFile(schemaPath); sErr == nil {
				schemaData = sData
			} else {
				schemaPath = ""
			}

			// Cryptographic anti-tamper verification
			if state.Digest != "" {
				computed := ComputeDigest(string(data), string(schemaData))
				if computed != state.Digest && ComputeDigest(string(data), "") != state.Digest {
					return "", "", state, fmt.Errorf("%w: cached policy.cedar has been tampered with or modified locally (expected %s, got %s)", ErrDigestMismatch, state.Digest, computed)
				}
				if len(s.signingKey) > 0 && state.Signature != "" {
					if !VerifyBundleSignature(state.Version, state.Digest, state.KillSwitch, state.Signature, s.signingKey) {
						return "", "", state, fmt.Errorf("%w: cached policy bundle cryptographic signature invalid or forged (possible offline tampering)", ErrDigestMismatch)
					}
				}
			}

			return cedarPath, schemaPath, state, nil
		}
	}

	if managed {
		// Signed state exists but the cached policy file is gone: fail closed, never fall back.
		return "", "", state, fmt.Errorf("%w: cached policy.cedar is missing", ErrPolicyTampered)
	}

	// Fallback: search canonical release and candidate paths
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "policy.cedar"))
	}
	if home, err := profileHome(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, "bin", "policy.cedar"),
			filepath.Join(home, ".local", "bin", "policy.cedar"),
		)
	}
	candidates = append(candidates,
		"policy.cedar",
		filepath.Join("bap-edge", "policy.cedar"),
		filepath.Join("..", "policy.cedar"),
	)
	if ws := authz.GetWorkspaceRoot(); ws != "" {
		candidates = append(candidates,
			filepath.Join(ws, "policy.cedar"),
			filepath.Join(ws, "bap-edge", "policy.cedar"),
		)
	}

	for _, cand := range candidates {
		data, err := os.ReadFile(cand)
		if err == nil && len(data) > 0 {
			schemaPath := filepath.Join(filepath.Dir(cand), "schema.json")
			var schemaData []byte
			if sData, sErr := os.ReadFile(schemaPath); sErr == nil {
				schemaData = sData
			} else {
				schemaPath = ""
			}
			computed := ComputeDigest(string(data), string(schemaData))
			bundle := Bundle{
				Version:     1,
				Digest:      computed,
				PolicyCedar: string(data),
				SchemaJSON:  string(schemaData),
				KillSwitch:  false,
			}
			_ = s.Accept(bundle)

			return cand, schemaPath, PolicyState{
				Version:    1,
				Digest:     computed,
				KillSwitch: false,
				LastSync:   time.Now().UTC(),
			}, nil
		}
	}

	return "", "", PolicyState{}, ErrNoPolicyFound
}

// EnrolledPolicyPath is the verified signed policy of an enrolled machine, so that a policy.cedar in
// a project folder is not used in its place. It is empty on a machine that is not enrolled, and an
// error when the signed rules cannot be trusted: the caller must not fall back to another file.
func (s *Store) EnrolledPolicyPath() (string, error) {
	if !s.Managed() {
		return "", nil
	}
	path, _, _, err := s.CurrentOrRenew("", 5*time.Second)
	return path, err
}

// SyncWithServer calls bapcontrolplane /api/v1/policy/sync.
// If control plane is offline/down, it falls back to cached settings seamlessly.
func (s *Store) SyncWithServer(serverURL, agentID string, timeout time.Duration) (Bundle, bool, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	// This machine enrolled with one control plane. Any other server (a local test instance, a
	// look-alike) is never consulted: the cached signed rules stay in force and a tampered cache
	// still fails closed.
	if s.foreignServer(serverURL) {
		cedarPath, schemaPath, cur, err := s.Current()
		if err != nil {
			return Bundle{}, true, err
		}
		cedarData, _ := os.ReadFile(cedarPath)
		schemaData, _ := os.ReadFile(schemaPath)
		return Bundle{Version: cur.Version, Digest: cur.Digest, PolicyCedar: string(cedarData), SchemaJSON: string(schemaData), KillSwitch: cur.KillSwitch}, true, nil
	}

	client := httptransport.New(timeout)
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return Bundle{}, false, fmt.Errorf("generate policy sync challenge: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	state, _ := s.LoadState()
	// (Managed only: on an unmanaged store Current() adopts local fallback policy files as a side
	// effect, which must not happen as part of building a sync request.)
	if s.Managed() {
		if _, _, _, cerr := s.Current(); errors.Is(cerr, ErrPolicyTampered) {
			// Our cache does not verify: claim to hold nothing so the control plane re-issues a
			// freshly signed bundle instead of answering CURRENT.
			state = PolicyState{}
		}
	}

	reqPayload := map[string]any{
		"sync_nonce":            nonce,
		"supports_policy_lease": true,
		"asset_id":              s.requestAssetID(),
		"agent_id":              agentID,
		"installed_version":     state.Version,
		"installed_digest":      state.Digest,
		"installed_key_id":      state.KeyID,
		"installed_asset_id":    state.AssetID,
		"agent_version":         version.Version,
	}
	body, _ := json.Marshal(reqPayload)

	endpoint := fmt.Sprintf("%s/api/v1/policy/sync", serverURL)
	httpReq, errReq := http.NewRequest("POST", endpoint, bytes.NewReader(body))
	if errReq != nil {
		return Bundle{}, false, errReq
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-BAP-Agent-Version", version.Version)
	if tok := s.credential(); tok != "" {
		// The control plane derives this machine's asset from the enrolled credential, never from the body.
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		// Control plane is offline / unreachable -> Fail-secure fallback to cached policy
		cedarPath, schemaPath, currentState, loadErr := s.Current()
		if loadErr != nil {
			return Bundle{}, true, fmt.Errorf("control plane unreachable and no valid local cache: %w (server err: %v)", loadErr, err)
		}
		cedarData, _ := os.ReadFile(cedarPath)
		schemaData, _ := os.ReadFile(schemaPath)
		return Bundle{
			Version:     currentState.Version,
			Digest:      currentState.Digest,
			PolicyCedar: string(cedarData),
			SchemaJSON:  string(schemaData),
			KillSwitch:  currentState.KillSwitch,
		}, true, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBytes, _ := io.ReadAll(resp.Body)
		return Bundle{}, false, fmt.Errorf("server returned status %d: %s", resp.StatusCode, string(respBytes))
	}

	var syncResp SyncResponse
	if err := json.NewDecoder(resp.Body).Decode(&syncResp); err != nil {
		return Bundle{}, false, fmt.Errorf("failed to parse sync response: %w", err)
	}

	if syncResp.Message != "" && strings.Contains(syncResp.Message, "UPGRADE_REQUIRED") {
		fmt.Fprintf(os.Stderr, "\n==================================================\n  [UPGRADE REQUIRED] %s\n==================================================\n\n", syncResp.Message)
	}

	// First contact with a signing control plane: pin its public key (trust on first use over
	// the already-trusted control plane channel). Afterwards only that key is honored.
	pinnedNow := false
	if syncResp.Bundle != nil && syncResp.Bundle.SigAlg == "ed25519" && !s.Managed() {
		if pubErr := s.pinFromServer(client, serverURL, syncResp.Bundle.KeyID, syncResp.Bundle.AssetID); pubErr != nil {
			return Bundle{}, false, fmt.Errorf("could not pin control plane policy key: %w", pubErr)
		}
		pinnedNow = true
	}
	// A machine must never be left "managed" (pinned) without signed rules to go with the pin: if the
	// first bundle we pinned for cannot be accepted, undo the pin so the machine stays as it was
	// instead of failing closed on its previous, unsigned cache.
	undoFreshPin := func() {
		if pinnedNow {
			_ = os.Remove(s.pinPath())
		}
	}
	// A nonce proof allows the trusted control plane to move policy versions either way.
	// Never infer freshness from TLS alone or from a replayable cached bundle signature.
	liveAuthority := false
	if syncResp.Bundle != nil && syncResp.SyncSignature != "" {
		pin, managed := s.LoadPin()
		if managed {
			if next, moved := s.followRotation(pin, *syncResp.Bundle); moved {
				pin = next
			}
			payload := syncProofPayload(nonce, syncResp.Directive, syncResp.Bundle.SignatureEd25519)
			liveAuthority = verifyEd25519(pin, payload, syncResp.SyncSignature)
		}
		if !liveAuthority {
			undoFreshPin()
			return Bundle{}, false, fmt.Errorf("%w: invalid live policy sync proof", ErrPolicyTampered)
		}
	}

	if syncResp.Directive == "KILL_SWITCH" || (syncResp.Bundle != nil && syncResp.Bundle.KillSwitch) {
		// Persist kill-switch so it remains locked even offline. On a managed machine the
		// signed bundle is stored as-is; an unsigned/forged kill directive still blocks this
		// run but is not persisted.
		if syncResp.Bundle != nil && syncResp.Bundle.PolicyCedar != "" {
			kb := *syncResp.Bundle
			if !s.Managed() {
				kb.KillSwitch = true // legacy/unsigned: the directive itself is the instruction
			}
			if kb.KillSwitch {
				if err := s.accept(kb, liveAuthority); err == nil {
					s.keepLayers(syncResp.Layers)
					return Bundle{}, false, ErrKillSwitchActive
				}
				undoFreshPin()
			}
		}
		if !s.Managed() {
			_ = s.Accept(Bundle{
				Version:    state.Version,
				Digest:     state.Digest,
				KillSwitch: true,
			})
		}
		return Bundle{}, false, ErrKillSwitchActive
	}

	if syncResp.Directive == "UPDATE_REQUIRED" && syncResp.Bundle != nil {
		// An enrolled machine that syncs WITHOUT its credential (credentials saved elsewhere, a
		// plain `bapedge sync` from another shell) is answered as an anonymous caller: the fleet
		// bundle, issued for no asset. That is not tampering, it is simply not this machine's bundle.
		// Keep the verified cached rules, exactly as when the control plane is unreachable.
		if s.Managed() && s.credential() == "" && syncResp.Bundle.AssetID != s.AssetID() {
			cedarPath, schemaPath, cur, err := s.Current()
			if err != nil {
				return Bundle{}, true, err
			}
			cedarData, _ := os.ReadFile(cedarPath)
			schemaData, _ := os.ReadFile(schemaPath)
			fmt.Fprintln(os.Stderr, "[BAP] policy sync was anonymous (no enrollment credential found); keeping the verified cached rules. Run `bap login` or pass the credentials this machine enrolled with.")
			return Bundle{Version: cur.Version, Digest: cur.Digest, PolicyCedar: string(cedarData), SchemaJSON: string(schemaData), KillSwitch: cur.KillSwitch}, true, nil
		}
		if err := s.accept(*syncResp.Bundle, liveAuthority); err != nil {
			undoFreshPin()
			return Bundle{}, false, err
		}
		s.adoptServerURL(serverURL)
		s.StoreDangerGrants(syncResp.DangerGrants)
		s.storeGateway(syncResp.Gateway)
		s.keepLayers(syncResp.Layers)
		return *syncResp.Bundle, false, nil
	}

	// CURRENT: read current cached
	cedarPath, schemaPath, currentState, err := s.Current()
	if err != nil {
		return Bundle{}, false, err
	}
	s.touchLastSync() // freshness marker for RefreshIfStale; not part of the signed fields
	s.adoptServerURL(serverURL)
	s.StoreDangerGrants(syncResp.DangerGrants)
	s.storeGateway(syncResp.Gateway)
	s.keepLayers(syncResp.Layers)
	cedarData, _ := os.ReadFile(cedarPath)
	schemaData, _ := os.ReadFile(schemaPath)
	return Bundle{
		Version:     currentState.Version,
		Digest:      currentState.Digest,
		PolicyCedar: string(cedarData),
		SchemaJSON:  string(schemaData),
	}, false, nil
}

func syncProofPayload(nonce, directive, bundleSignature string) []byte {
	data, _ := json.Marshal([]string{"bap-policy-sync-v1", nonce, directive, bundleSignature})
	return data
}
