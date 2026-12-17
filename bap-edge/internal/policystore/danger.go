package policystore

import (
	"bap-edge/pkg/version"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The danger zone: options that LOOSEN enforcement. They are off unless the control plane an
// administrator enrolled this machine with has switched them on for this machine, and only for a
// limited time. Nothing local (an environment variable, a file in the profile, a command line)
// can switch one on.
const (
	DangerHooksDisabled = "hooks-disabled" // BAP_HOOKS=false, BAP_DISABLE_HOOKS, BAP_MODE=disabled
	DangerAuditMode     = "audit-mode"     // enforcement mode other than "enforce"
	DangerDevOverride   = "dev-override"   // the developer override window
	DangerInsecureTLS   = "insecure-tls"   // BAP_INSECURE_SKIP_VERIFY
	DangerAutoApprove   = "auto-approve"   // zsp autoapprove on
)

// DangerOptions lists every option, in the order the control plane shows them.
var DangerOptions = []string{DangerHooksDisabled, DangerAuditMode, DangerDevOverride, DangerInsecureTLS, DangerAutoApprove}

// ValidDangerOption reports whether id names a danger option.
func ValidDangerOption(id string) bool {
	for _, o := range DangerOptions {
		if o == id {
			return true
		}
	}
	return false
}

// MaxDangerGrantLifetime caps how long one grant may be valid. The control plane never signs a
// longer one, and a client refuses one that claims to be: a grant is the only revocation a machine
// that is offline can honour, so it must run out on its own.
const MaxDangerGrantLifetime = 24 * time.Hour

// DangerGrant is one option switched on for one machine by one control plane.
type DangerGrant struct {
	ID        string `json:"id"`
	Asset     string `json:"asset"`     // the machine it was issued for
	Issuer    string `json:"issuer"`    // scheme://host[:port] of the control plane that issued it
	KeyID     string `json:"key_id"`    // the policy key that signed it
	NotAfter  string `json:"not_after"` // RFC 3339
	Signature string `json:"signature"` // Ed25519 by the control plane's policy key, base64
}

// DangerPayload is the exact byte string that is signed. Keep it byte for byte equal to
// bap-controlplane/internal/policy.DangerPayload and cchook's copy.
func DangerPayload(g DangerGrant) []byte {
	return []byte(fmt.Sprintf("bap-danger-v1\nissuer=%s\nasset=%s\nkey=%s\nid=%s\nnot_after=%s\n",
		g.Issuer, g.Asset, g.KeyID, g.ID, g.NotAfter))
}

// LockedServerProvider returns the control plane an administrator locked this machine to in the
// managed configuration (a folder the user cannot write), when there is one. Registered by cmd.
var LockedServerProvider func() (string, bool)

// lockedServerMismatch reports the locked control plane and whether serverURL is a different one.
func lockedServerMismatch(serverURL string) (string, bool) {
	if LockedServerProvider == nil {
		return "", false
	}
	locked, ok := LockedServerProvider()
	if !ok || strings.TrimSpace(locked) == "" {
		return "", false
	}
	locked = normalizeServerURL(locked)
	return locked, normalizeServerURL(serverURL) != locked
}

// dangerIssuerError says why a control plane may not be the source of danger grants, or "" if it may.
// A control plane that is not reachable by anyone but this machine (loopback, a plain http address)
// is the one a user stands up to authorise themselves, so it can never switch a danger option on.
// Builds made for development (-tags devoverride) are the only exception.
func dangerIssuerError(serverURL string) string {
	if version.DevOverridesAllowed() {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return "the control plane address is not recorded"
	}
	if u.Scheme != "https" {
		return "the control plane is not reached over https"
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "the control plane is this machine"
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return "the control plane is this machine"
	}
	return ""
}

// verifyDangerGrant checks one grant against the pinned trust anchor.
func verifyDangerGrant(pin TrustAnchor, g DangerGrant, now time.Time) error {
	if pin.PublicKey == "" || pin.KeyID == "" || pin.KeyID == "corrupt" {
		return fmt.Errorf("the control plane key is not pinned")
	}
	if pin.ServerURL == "" {
		return fmt.Errorf("this machine has not recorded which control plane it enrolled with; sync once with it")
	}
	if pin.AssetID == "" {
		return fmt.Errorf("this machine has no enrolled identity")
	}
	if msg := dangerIssuerError(pin.ServerURL); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	if normalizeServerURL(g.Issuer) != pin.ServerURL {
		return fmt.Errorf("issued by %s, not by the control plane this machine enrolled with (%s)", normalizeServerURL(g.Issuer), pin.ServerURL)
	}
	if g.KeyID != pin.KeyID {
		return fmt.Errorf("signed by key %s, not the pinned key %s", g.KeyID, pin.KeyID)
	}
	if g.Asset != pin.AssetID {
		return fmt.Errorf("issued for another machine")
	}
	until, err := time.Parse(time.RFC3339, g.NotAfter)
	if err != nil {
		return fmt.Errorf("no valid expiry")
	}
	if !now.Before(until) {
		return fmt.Errorf("expired at %s", g.NotAfter)
	}
	if until.Sub(now) > MaxDangerGrantLifetime+time.Minute {
		return fmt.Errorf("claims to last longer than %s", MaxDangerGrantLifetime)
	}
	if !verifyEd25519(pin, DangerPayload(g), g.Signature) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}

func (s *Store) dangerPath() string { return filepath.Join(s.directory, "danger-grants.json") }

// StoreDangerGrants replaces the stored grants with those in a control plane response that verify
// now. A response without any (the option was switched off, or the machine was never given one)
// clears them, so disabling an option takes effect at the next sync instead of at expiry.
func (s *Store) StoreDangerGrants(grants []DangerGrant) {
	pin, ok := s.LoadPin()
	if !ok {
		return
	}
	now := time.Now()
	kept := make([]DangerGrant, 0, len(grants))
	for _, g := range grants {
		if ValidDangerOption(g.ID) && verifyDangerGrant(pin, g, now) == nil {
			kept = append(kept, g)
		}
	}
	if len(kept) == 0 {
		_ = os.Remove(s.dangerPath())
		return
	}
	data, err := json.MarshalIndent(kept, "", "  ")
	if err != nil {
		return
	}
	_ = writeCacheFile(s.dangerPath(), data)
}

// DangerAllowed says whether the danger option id is switched on for this machine, and why not
// when it is not. A machine with no control plane gets nothing, except a developer build
// (-tags devoverride), which keeps the local switches it always had.
func (s *Store) DangerAllowed(id string) (bool, string) {
	if !ValidDangerOption(id) {
		return false, "unknown danger option"
	}
	pin, managed := s.LoadPin()
	if !managed {
		if version.DevOverridesAllowed() {
			return true, "developer build with no control plane"
		}
		return false, "this machine is not enrolled with a control plane, and only a control plane can switch this on"
	}
	if locked, mismatch := lockedServerMismatch(pin.ServerURL); mismatch {
		return false, fmt.Sprintf("this machine's enrollment (%s) is not the control plane its administrator locked it to (%s)", pin.ServerURL, locked)
	}
	data, err := os.ReadFile(s.dangerPath())
	if err != nil {
		return false, "your control plane has not switched this on for this machine"
	}
	var grants []DangerGrant
	if json.Unmarshal(data, &grants) != nil {
		return false, "the stored danger grants are unreadable"
	}
	now := time.Now()
	reason := "your control plane has not switched this on for this machine"
	for _, g := range grants {
		if g.ID != id {
			continue
		}
		if err := verifyDangerGrant(pin, g, now); err != nil {
			reason = "the grant for this option is not valid: " + err.Error()
			continue
		}
		return true, "switched on by " + pin.ServerURL + " until " + g.NotAfter
	}
	return false, reason
}

// TrustDirRedirect names the environment variable that moves where this machine keeps its pin and
// danger grants, or "". Whoever can set it can point the checks at a pin and a grant they made
// themselves, which would verify perfectly: the attacker controls both sides.
func TrustDirRedirect() string {
	for _, name := range []string{"BAP_POLICY_DIR", "BAP_STATE_DIR"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return name
		}
	}
	return ""
}

// DangerAllowed asks the machine's own policy store. In a distribution build it refuses outright when
// the state or policy directory has been redirected by the environment: the pin the grants are
// checked against must be the machine's own, not one the caller supplied.
func DangerAllowed(id string) (bool, string) {
	if name := TrustDirRedirect(); name != "" && !version.DevOverridesAllowed() {
		return false, name + " is set, so the enrollment this machine would check a grant against is not its own; danger-zone options are refused until it is unset"
	}
	return New(DefaultPolicyDir()).DangerAllowed(id)
}
