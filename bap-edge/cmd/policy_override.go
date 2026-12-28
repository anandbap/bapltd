package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bap-edge/internal/config"
	"bap-edge/internal/policystore"
	"bap-edge/pkg/version"
)

// permittedPolicyPath returns the caller's --policy (or BAP_POLICY_PATH) if it may be used, else "".
// On an enrolled machine running a release build the control plane's signed rules are the only
// source, unless an administrator has switched the developer override on for this machine.
// shortcut: a redirected BAP_STATE_DIR looks unenrolled; that identity gets no company access.
func permittedPolicyPath(requested string) string {
	if requested == "" || version.DevOverridesAllowed() || !policystore.New("").Managed() {
		return requested
	}
	// A locked machine's hook passes the administrator's policy, installed beside bapedge.
	if _, locked := config.LockedControlPlaneURL(); locked {
		if exe, err := os.Executable(); err == nil && strings.EqualFold(filepath.Dir(exe), filepath.Dir(filepath.Clean(requested))) {
			return requested
		}
	}
	if ok, _ := policystore.DangerAllowed(policystore.DangerDevOverride); ok {
		return requested
	}
	fmt.Fprintln(os.Stderr, "[BAP] --policy / BAP_POLICY_PATH ignored: this machine is enrolled and uses your company's signed rules. An administrator can allow a developer override.")
	return ""
}
