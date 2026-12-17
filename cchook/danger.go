package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The danger zone, as the hook sees it. Options that LOOSEN enforcement are off unless the control
// plane this machine enrolled with has switched them on for this machine, for a limited time.
// Nothing local (an environment variable, a file in the profile) can switch one on.
//
// This is a second implementation of bap-edge/internal/policystore/danger.go. The hook is a separate
// module and cannot import it. Both verify the same signed bytes (dangerPayload), and both modules
// carry the same golden-bytes test, so a change to one that is not made to the other fails a build.
const (
	dangerHooksDisabled = "hooks-disabled"
	dangerAuditMode     = "audit-mode"
	dangerDevOverride   = "dev-override"
)

// maxDangerGrantLifetime caps how long one grant may be valid; see policystore.MaxDangerGrantLifetime.
const maxDangerGrantLifetime = 24 * time.Hour

type dangerGrant struct {
	ID        string `json:"id"`
	Asset     string `json:"asset"`
	Issuer    string `json:"issuer"`
	KeyID     string `json:"key_id"`
	NotAfter  string `json:"not_after"`
	Signature string `json:"signature"`
}

type dangerPin struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	AssetID   string `json:"asset_id"`
	ServerURL string `json:"server_url"`
}

// dangerPayload is the exact byte string the control plane signs.
func dangerPayload(g dangerGrant) []byte {
	return []byte(fmt.Sprintf("bap-danger-v1\nissuer=%s\nasset=%s\nkey=%s\nid=%s\nnot_after=%s\n",
		g.Issuer, g.Asset, g.KeyID, g.ID, g.NotAfter))
}

// hookDevBuild reports a build made without the distribution flag. Such a build keeps the local
// switches when the machine has no control plane; a distribution build never does.
func hookDevBuild() bool { return strings.EqualFold(strings.TrimSpace(AllowDevOverrides), "true") }

// trustDirSeam lets a test give the check its own directory. Production code never sets it.
var trustDirSeam string

func hookPolicyDir() string {
	if trustDirSeam != "" {
		return trustDirSeam
	}
	if dir := strings.TrimSpace(os.Getenv("BAP_POLICY_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(hookStateDir(), "policy")
}

// hookTrustDirRedirect names the environment variable that moves where the pin and grants are read
// from, or "". In a distribution build such a redirect is never believed: whoever sets it can supply a
// pin and a grant of their own that verify perfectly.
func hookTrustDirRedirect() string {
	if trustDirSeam != "" || hookDevBuild() {
		return ""
	}
	for _, name := range []string{"BAP_POLICY_DIR", "BAP_STATE_DIR"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return name
		}
	}
	return ""
}

// normalizeOrigin reduces a control plane URL to scheme://host[:port], lower case.
func normalizeOrigin(raw string) string {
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

// hookLockedServer is the control plane an administrator locked this machine to in the managed
// configuration, a folder the user cannot write.
func hookLockedServer() (string, bool) {
	dir := hookManagedDir()
	if dir == "" {
		return "", false
	}
	for _, name := range []string{"config.json", "bap-config.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var cfg struct {
			ControlPlaneURL string `json:"controlplane_url"`
			LockEndpoints   bool   `json:"lock_endpoints"`
			Environment     string `json:"environment"`
		}
		if json.Unmarshal(data, &cfg) != nil {
			continue
		}
		if !cfg.LockEndpoints && !strings.EqualFold(strings.TrimSpace(cfg.Environment), "production") {
			return "", false
		}
		if strings.TrimSpace(cfg.ControlPlaneURL) == "" {
			return "", false
		}
		return normalizeOrigin(cfg.ControlPlaneURL), true
	}
	return "", false
}

// dangerIssuerError says why a control plane may not be the source of danger grants, or "" if it may.
// One that only this machine can reach is the control plane a user stands up to authorise themselves.
func dangerIssuerError(serverURL string) string {
	if hookDevBuild() {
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

func verifyDangerSignature(pubB64 string, payload []byte, sigB64 string) bool {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
}

func verifyDangerGrant(pin dangerPin, g dangerGrant, now time.Time) error {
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
	if normalizeOrigin(g.Issuer) != normalizeOrigin(pin.ServerURL) {
		return fmt.Errorf("issued by %s, not by the control plane this machine enrolled with (%s)", normalizeOrigin(g.Issuer), normalizeOrigin(pin.ServerURL))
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
	if until.Sub(now) > maxDangerGrantLifetime+time.Minute {
		return fmt.Errorf("claims to last longer than %s", maxDangerGrantLifetime)
	}
	if !verifyDangerSignature(pin.PublicKey, dangerPayload(g), g.Signature) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}

// hookDangerAllowed says whether the danger option id is switched on for this machine, and why not
// when it is not. Anything that cannot be verified is "not switched on".
func hookDangerAllowed(id string) (bool, string) {
	if name := hookTrustDirRedirect(); name != "" {
		return false, name + " is set, so the enrollment this machine would check a grant against is not its own; danger-zone options are refused until it is unset"
	}
	dir := hookPolicyDir()
	data, err := os.ReadFile(filepath.Join(dir, "policy-trust.json"))
	if err != nil {
		if hookDevBuild() {
			return true, "developer build with no control plane"
		}
		return false, "this machine is not enrolled with a control plane, and only a control plane can switch this on"
	}
	var pin dangerPin
	if json.Unmarshal(data, &pin) != nil || pin.PublicKey == "" {
		pin = dangerPin{KeyID: "corrupt"} // a pin that cannot be read is a pin that cannot be trusted
	}
	if locked, ok := hookLockedServer(); ok && normalizeOrigin(pin.ServerURL) != locked {
		return false, fmt.Sprintf("this machine's enrollment (%s) is not the control plane its administrator locked it to (%s)", normalizeOrigin(pin.ServerURL), locked)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "danger-grants.json"))
	if err != nil {
		return false, "your control plane has not switched this on for this machine"
	}
	var grants []dangerGrant
	if json.Unmarshal(raw, &grants) != nil {
		return false, "the stored danger grants are unreadable"
	}
	reason := "your control plane has not switched this on for this machine"
	now := time.Now()
	for _, g := range grants {
		if g.ID != id {
			continue
		}
		if err := verifyDangerGrant(pin, g, now); err != nil {
			reason = "the grant for this option is not valid: " + err.Error()
			continue
		}
		return true, "switched on by " + normalizeOrigin(pin.ServerURL) + " until " + g.NotAfter
	}
	return false, reason
}

var dangerNoticeOnce sync.Map

// noteDangerRefused says, once per process and option, that a local request to loosen enforcement
// was ignored. The hook has nobody to ask, so it keeps enforcing and leaves a line in its log.
func noteDangerRefused(id, asked, why string) {
	if _, seen := dangerNoticeOnce.LoadOrStore(id, true); seen {
		return
	}
	hookLog("DANGER ZONE: %s ignored (%s is off): %s", asked, id, why)
	queueDangerRefusal(id, asked, why) // also lands in the session's history (danger_audit.go)
}
