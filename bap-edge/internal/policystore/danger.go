package policystore

import (
	"bap-edge/pkg/version"
	"bap-layers"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// The danger zone: options that LOOSEN enforcement. They are off unless the Realm and Enclave
// layers from the control plane this machine enrolled with set them to allow. Nothing local (an
// environment variable, a file in the profile, a command line) can switch one on.
const (
	DangerHooksDisabled = layers.ControlHooksDisabled // BAP_HOOKS=false, BAP_DISABLE_HOOKS, BAP_MODE=disabled
	DangerAuditMode     = layers.ControlAuditMode     // enforcement mode other than "enforce"
	DangerDevOverride   = layers.ControlDevOverride   // the developer override window
	DangerInsecureTLS   = layers.ControlInsecureTLS   // BAP_INSECURE_SKIP_VERIFY
	DangerAutoApprove   = layers.ControlAutoApprove   // zsp autoapprove on
)

// DangerOptions lists every option.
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

// dangerIssuerError says why a control plane may not switch danger options on, or "" if it may.
// A control plane that is not reachable by anyone but this machine (loopback, a plain http address)
// is the one a user stands up to authorise themselves. Builds made for development
// (-tags devoverride) are the only exception.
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

// DangerAllowed says whether the danger option id is switched on for this machine, and why not
// when it is not. A machine with no control plane gets nothing, except a developer build
// (-tags devoverride), which keeps the local switches it always had.
func (s *Store) DangerAllowed(id string) (bool, string) {
	if !ValidDangerOption(id) {
		return false, "unknown danger option"
	}
	if id == DangerDevOverride && !version.DevOverridesAllowed() {
		return false, "only a developer build has the developer override"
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
	if msg := dangerIssuerError(pin.ServerURL); msg != "" {
		return false, msg
	}
	if layers.Evaluate(s.LayerStack(), []string{id}, time.Now()).Level != layers.Allow {
		return false, "your control plane has not switched this on for this machine"
	}
	return true, "switched on by " + pin.ServerURL
}

// TrustDirRedirect names the environment variable that moves where this machine keeps its pin and
// layers, or "". Whoever can set it can point the checks at a pin and layers they made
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
// the state or policy directory has been redirected by the environment: the pin the layers are
// checked against must be the machine's own, not one the caller supplied.
func DangerAllowed(id string) (bool, string) {
	if name := TrustDirRedirect(); name != "" && !version.DevOverridesAllowed() {
		return false, name + " is set, so the enrollment this machine would check its layers against is not its own; danger-zone options are refused until it is unset"
	}
	return New(DefaultPolicyDir()).DangerAllowed(id)
}
