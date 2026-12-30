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

	"bap-layers"
)

// The danger zone, as the hook sees it. Options that LOOSEN enforcement are off unless the Realm
// and Enclave layers from the control plane this machine enrolled with set them to allow. Nothing
// local (an environment variable, a file in the profile) can switch one on.
//
// The hook reads the same files as bap-edge/internal/policystore and decides with the same
// bap-layers evaluator, so the two cannot disagree about what the layers say.
const (
	dangerHooksDisabled = layers.ControlHooksDisabled
	dangerAuditMode     = layers.ControlAuditMode
	dangerDevOverride   = layers.ControlDevOverride
)

type dangerPin struct {
	PublicKey string `json:"public_key"`
	AssetID   string `json:"asset_id"`
	ServerURL string `json:"server_url"`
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

// hookTrustDirRedirect names the environment variable that moves where the pin and layers are read
// from, or "". In a distribution build such a redirect is never believed: whoever sets it can supply a
// pin and layers of their own that verify perfectly.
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

// dangerIssuerError says why a control plane may not switch danger options on, or "" if it may.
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

// hookLayerStack is the cached layers, verified against the pin. Anything missing or unproven denies.
func hookLayerStack(dir string, pin dangerPin) layers.Stack {
	missing := layers.Stack{Chain: []layers.Slot{{Problem: "missing"}}}
	pub, err := base64.StdEncoding.DecodeString(pin.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return missing
	}
	data, err := os.ReadFile(filepath.Join(dir, "policy-layers.json"))
	if err != nil {
		return missing
	}
	var b layers.Bundle
	if json.Unmarshal(data, &b) != nil {
		return missing
	}
	return b.Stack(pub, pin.AssetID)
}

// hookDangerAllowed says whether the danger option id is switched on for this machine, and why not
// when it is not. Anything that cannot be verified is "not switched on".
func hookDangerAllowed(id string) (bool, string) {
	if name := hookTrustDirRedirect(); name != "" {
		return false, name + " is set, so the enrollment this machine would check its layers against is not its own; danger-zone options are refused until it is unset"
	}
	if id == dangerDevOverride && !hookDevBuild() {
		return false, "only a developer build has the developer override"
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
	if json.Unmarshal(data, &pin) != nil {
		pin = dangerPin{} // a pin that cannot be read is a pin that cannot be trusted
	}
	if locked, ok := hookLockedServer(); ok && normalizeOrigin(pin.ServerURL) != locked {
		return false, fmt.Sprintf("this machine's enrollment (%s) is not the control plane its administrator locked it to (%s)", normalizeOrigin(pin.ServerURL), locked)
	}
	if msg := dangerIssuerError(pin.ServerURL); msg != "" {
		return false, msg
	}
	if layers.Evaluate(hookLayerStack(dir, pin), []string{id}, time.Now()).Level != layers.Allow {
		return false, "your control plane has not switched this on for this machine"
	}
	return true, "switched on by " + normalizeOrigin(pin.ServerURL)
}

var dangerNoticeOnce sync.Map

// noteDangerRefused says, once per process and option, that a local request to loosen enforcement
// was ignored.
func noteDangerRefused(id, asked, why string) {
	if _, seen := dangerNoticeOnce.LoadOrStore(id, true); seen {
		return
	}
	fmt.Fprintf(os.Stderr, "[BAP] %s ignored: %s.\n", asked, why)
	queueDangerRefusal(id, asked, why) // also lands in the session's history (danger_audit.go)
}
