package policystore

import (
	"bap-edge/internal/passkey"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrPolicyTampered means the locally cached rules (policy, state, enforcement flags or the
// pinned trust anchor) do not verify. The edge must not run on them: it fails closed until a
// freshly signed bundle is accepted from the control plane.
var ErrPolicyTampered = errors.New("policy integrity violation: cached rules failed signature verification; fail-closed until the control plane re-issues them")

var ErrPolicyExpired = errors.New("signed policy offline budget expired; reconnect to the enrolled control plane and sync; cached authority cannot be extended locally")

// TrustAnchor is the control plane's policy-signing public key, pinned at enrollment.
type TrustAnchor struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // standard base64
	// AssetID is the machine identity bound at enrollment. Empty for machines that pinned the key
	// by first contact before enrollment binding existed; they upgrade on their first authenticated sync.
	AssetID string `json:"asset_id,omitempty"`
	// ServerURL is the control plane this machine enrolled with. Policy is only ever taken from
	// it: a different control plane (a local test instance, a look-alike) is ignored rather than
	// allowed to change, break or hijack this machine's rules.
	ServerURL string `json:"server_url,omitempty"`
	PinnedAt  string `json:"pinned_at"`
}

// normalizeServerURL reduces a control plane URL to scheme://host[:port], lower case, so that
// trailing slashes and paths do not make the same server look different.
func normalizeServerURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(raw, "/"))
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// foreignServer reports whether serverURL is a control plane other than the one this machine
// enrolled with. Machines pinned before the URL was recorded (empty) are not affected.
func (s *Store) foreignServer(serverURL string) bool {
	pin, ok := s.LoadPin()
	if !ok || pin.ServerURL == "" {
		return false
	}
	return normalizeServerURL(serverURL) != pin.ServerURL
}

// adoptServerURL records the control plane for a machine that was pinned before URLs were
// recorded. It is only called after a bundle verified under the already-pinned key.
func (s *Store) adoptServerURL(serverURL string) {
	pin, ok := s.LoadPin()
	if !ok || pin.ServerURL != "" || pin.PublicKey == "" {
		return
	}
	pin.ServerURL = normalizeServerURL(serverURL)
	_ = s.writePin(pin)
}

// CredentialProvider returns the enrolled workstation credential (OTC or OIDC session token)
// used to authenticate policy sync. Registered by the cmd package; nil/empty means anonymous.
var CredentialProvider func() string

func currentCredential() string {
	if CredentialProvider == nil {
		return ""
	}
	return CredentialProvider()
}

func (s *Store) pinPath() string { return filepath.Join(s.directory, "policy-trust.json") }

// LoadPin returns the pinned trust anchor, if any. A store with a pin is "managed": it only
// accepts and trusts Ed25519-signed bundles issued for this asset.
func (s *Store) LoadPin() (TrustAnchor, bool) {
	data, err := os.ReadFile(s.pinPath())
	if err != nil {
		return TrustAnchor{}, false
	}
	var ta TrustAnchor
	if json.Unmarshal(data, &ta) != nil || ta.PublicKey == "" {
		// A pin file that exists but is unreadable is treated as a pin we cannot honor:
		// callers see Managed()==true and fail closed.
		return TrustAnchor{KeyID: "corrupt"}, true
	}
	return ta, true
}

// Managed reports whether a trust anchor has ever been pinned on this machine.
func (s *Store) Managed() bool {
	_, ok := s.LoadPin()
	return ok
}

// PinKey pins the control plane's key on first contact. Re-pinning the SAME key is a no-op;
// pinning a different key is refused (rotation must be authorised by the current key).
func (s *Store) PinKey(keyID, publicKeyB64, assetID, serverURL string) error {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid policy public key")
	}
	if existing, ok := s.LoadPin(); ok {
		if existing.PublicKey == publicKeyB64 {
			return nil
		}
		return fmt.Errorf("%w: control plane offered a different signing key (%s) than the pinned one (%s); re-run `bap login` to re-enroll if the control plane key was replaced", ErrPolicyTampered, keyID, existing.KeyID)
	}
	return s.writePin(TrustAnchor{KeyID: keyID, PublicKey: publicKeyB64, AssetID: assetID, ServerURL: normalizeServerURL(serverURL), PinnedAt: time.Now().UTC().Format(time.RFC3339)})
}

// PinEnrollment pins the trust anchor handed out by an AUTHENTICATED enrollment (OTC register or
// OIDC login). Unlike first-contact pinning it may replace an existing pin: the enrollment
// itself proved who the control plane is, so this is also the recovery path after a key loss.
func (s *Store) PinEnrollment(keyID, publicKeyB64, assetID, serverURL string) error {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid policy public key")
	}
	// An administrator who locked this machine to one control plane (managed configuration, a folder
	// the user cannot write) decides the domain. Nothing a user or an agent types can change it.
	if locked, mismatch := lockedServerMismatch(serverURL); mismatch {
		return fmt.Errorf("%w: this machine is locked to the control plane %s by its administrator; refusing to enroll with %s",
			ErrPolicyTampered, locked, normalizeServerURL(serverURL))
	}
	// A machine already enrolled with one control plane must not be re-pointed at a different one
	// (a test instance, a look-alike, a mistyped URL): that would swap the rules it trusts and
	// everything those rules authorised. Re-enrolling with the SAME control plane (key rotation,
	// key loss) is always fine. There is deliberately no environment variable or flag for moving
	// to another control plane: an agent can set both. An administrator removes the enrollment.
	if existing, ok := s.LoadPin(); ok && existing.ServerURL != "" && serverURL != "" &&
		normalizeServerURL(serverURL) != existing.ServerURL {
		return fmt.Errorf("%w: this machine is enrolled with %s; refusing to re-pin to %s. Moving a machine to a different control plane needs an administrator to remove its enrollment (%s) first",
			ErrPolicyTampered, existing.ServerURL, normalizeServerURL(serverURL), s.pinPath())
	}
	// A reinstalled control plane names a new realm, which the cached layers would refuse. The next sync
	// restores them.
	if err := os.Remove(s.layersPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writePin(TrustAnchor{KeyID: keyID, PublicKey: publicKeyB64, AssetID: assetID, ServerURL: normalizeServerURL(serverURL), PinnedAt: time.Now().UTC().Format(time.RFC3339)})
}

// RestorePin puts a previously loaded trust anchor back (used to undo a failed enrollment).
func (s *Store) RestorePin(ta TrustAnchor) error { return s.writePin(ta) }

// RemovePin deletes the trust anchor, returning the machine to the unmanaged state it was in before.
func (s *Store) RemovePin() { _ = os.Remove(s.pinPath()) }

func (s *Store) writePin(ta TrustAnchor) error {
	data, _ := json.MarshalIndent(ta, "", "  ")
	tmp := s.pinPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.pinPath())
}

type rotationLink struct {
	OldKeyID  string `json:"old_key_id"`
	NewKeyID  string `json:"new_key_id"`
	NewPublic string `json:"new_public_key"`
	Signature string `json:"signature"`
}

// followRotation re-pins to the control plane's new key when the bundle carries a chain of
// rotation links, each signed by the key before it, starting at the key we already trust.
func (s *Store) followRotation(pin TrustAnchor, b Bundle) (TrustAnchor, bool) {
	if b.KeyID == pin.KeyID || len(b.KeyChain) == 0 {
		return pin, false
	}
	curID, curPub := pin.KeyID, pin.PublicKey
	for _, l := range b.KeyChain {
		if l.OldKeyID != curID {
			continue
		}
		payload := []byte(fmt.Sprintf("bap-policy-rotation-v1\nold=%s\nnew=%s\nnew_pub=%s\n", l.OldKeyID, l.NewKeyID, l.NewPublic))
		if !verifyEd25519(TrustAnchor{PublicKey: curPub}, payload, l.Signature) {
			return pin, false
		}
		raw, err := base64.StdEncoding.DecodeString(l.NewPublic)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return pin, false
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:8]) != l.NewKeyID {
			return pin, false
		}
		curID, curPub = l.NewKeyID, l.NewPublic
		if curID == b.KeyID {
			next := TrustAnchor{KeyID: curID, PublicKey: curPub, AssetID: pin.AssetID, ServerURL: pin.ServerURL, PinnedAt: time.Now().UTC().Format(time.RFC3339)}
			if s.writePin(next) != nil {
				return pin, false
			}
			return next, true
		}
	}
	return pin, false
}

// pinFromServer fetches /api/v1/policy/pubkey and pins it, after checking that it is the key
// the bundle claims to be signed with.
func (s *Store) pinFromServer(client *http.Client, serverURL, expectKeyID, assetID string) error {
	resp, err := client.Get(strings.TrimRight(serverURL, "/") + "/api/v1/policy/pubkey")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pubkey endpoint returned %d", resp.StatusCode)
	}
	var pk struct {
		Alg       string `json:"alg"`
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&pk); err != nil {
		return err
	}
	if pk.Alg != "ed25519" || pk.KeyID == "" || pk.KeyID != expectKeyID {
		return fmt.Errorf("control plane key id %q does not match signed bundle key id %q", pk.KeyID, expectKeyID)
	}
	return s.PinKey(pk.KeyID, pk.PublicKey, assetID, serverURL)
}

// canonicalPayload must match bap-controlplane/internal/policy.CanonicalBundlePayload byte for byte.
//
// approved lists the machine's administrator-approved effects; the line is only emitted when the
// list is non-empty, so machines without approvals sign and verify exactly as before.
func canonicalPayload(assetID string, version uint64, digest string, kill, strict bool, tier string, readExempt bool, updatedAt string, approved ...string) []byte {
	payload := fmt.Sprintf(
		"bap-policy-v2\nasset=%s\nversion=%d\ndigest=%s\nkill=%t\nstrict=%t\ntier=%s\nzsp_read_exempt=%t\nupdated_at=%s\n",
		assetID, version, digest, kill, strict, tier, readExempt, updatedAt,
	)
	if len(approved) > 0 {
		list := append([]string(nil), approved...)
		sort.Strings(list)
		uniq := list[:0]
		for i, v := range list {
			if i == 0 || v != list[i-1] {
				uniq = append(uniq, v)
			}
		}
		payload += "approved_effects=" + strings.Join(uniq, ",") + "\n"
	}
	return []byte(payload)
}

func verifyEd25519(pin TrustAnchor, payload []byte, sigB64 string) bool {
	pub, err := base64.StdEncoding.DecodeString(pin.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
}

// encodePermissionTiers is the canonical signed form: sorted "id:tier" pairs joined by commas.
// Keep in sync with bap-controlplane/internal/policy.EncodePermissionTiers.
func encodePermissionTiers(tiers map[string]string) string {
	if len(tiers) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tiers))
	for id, t := range tiers {
		parts = append(parts, id+":"+t)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// encodeProgramExceptions is the canonical signed form: one line of JSON in the order sent.
// Keep in sync with bap-controlplane/internal/policy.EncodeProgramExceptions.
func encodeProgramExceptions(list []ProgramException) string {
	if len(list) == 0 {
		return ""
	}
	data, err := json.Marshal(list)
	if err != nil {
		return ""
	}
	return string(data)
}

// encodeSensitivePaths is the canonical signed form: a sorted JSON array.
// Keep in sync with bap-controlplane/internal/policy.EncodeSensitivePaths.
func encodeSensitivePaths(list []string) string {
	if len(list) == 0 {
		return ""
	}
	sorted := append([]string(nil), list...)
	sort.Strings(sorted)
	data, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	return string(data)
}

// encodeApproverKeys is the canonical signed form: a JSON array sorted by credential ID.
// Keep in sync with bap-controlplane/internal/policy.EncodeApproverKeys.
func encodeApproverKeys(keys []passkey.Key) string {
	if len(keys) == 0 {
		return ""
	}
	sorted := append([]passkey.Key(nil), keys...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i].CredentialID, sorted[j].CredentialID) < 0 })
	data, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	return string(data)
}

// verifyBundleAgainstPin checks algorithm, key id, asset binding and the signature over every
// enforcement-relevant field.
func verifyBundleAgainstPin(pin TrustAnchor, assetID string, b Bundle, digest string) error {
	if b.SigAlg != "ed25519" || b.SignatureEd25519 == "" {
		return fmt.Errorf("%w: bundle is not Ed25519-signed", ErrPolicyTampered)
	}
	if b.KeyID != pin.KeyID {
		return fmt.Errorf("%w: bundle signed by unpinned key %s", ErrPolicyTampered, b.KeyID)
	}
	if b.AssetID != assetID {
		return fmt.Errorf("%w: bundle was issued for asset %q, not this machine (%q); if the control plane was reinstalled or this machine's enrollment changed, run `bap login` to re-enroll", ErrPolicyTampered, b.AssetID, assetID)
	}
	payload := canonicalPayload(assetID, b.Version, digest, b.KillSwitch, b.StrictToolEnforcement, b.EnforcementTier, b.ZSPReadExempt, b.UpdatedAt, b.ApprovedEffects...)
	// Same position as the control plane: after approved_effects, before valid_until, and only when set.
	if b.PromptCapture != "" {
		payload = append(payload, []byte("prompt_capture="+b.PromptCapture+"\n")...)
	}
	if enc := encodePermissionTiers(b.PermissionTiers); enc != "" {
		payload = append(payload, []byte("permission_tiers="+enc+"\n")...)
	}
	if enc := encodeProgramExceptions(b.ProgramExceptions); enc != "" {
		payload = append(payload, []byte("program_exceptions="+enc+"\n")...)
	}
	if enc := encodeSensitivePaths(b.SensitivePaths); enc != "" {
		payload = append(payload, []byte("sensitive_paths="+enc+"\n")...)
	}
	if b.ApprovalMode != "" {
		payload = append(payload, []byte("approval_mode="+b.ApprovalMode+"\n")...)
	}
	if enc := encodeApproverKeys(b.ApproverKeys); enc != "" {
		payload = append(payload, []byte("approver_keys="+enc+"\n")...)
	}
	if b.ValidUntil != "" {
		payload = append(payload, []byte("valid_until="+b.ValidUntil+"\n")...)
	}
	if !verifyEd25519(pin, payload, b.SignatureEd25519) {
		return fmt.Errorf("%w: signature does not match bundle contents", ErrPolicyTampered)
	}
	return nil
}
