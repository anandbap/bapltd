package config

import (
	"net"
	"net/url"
	"strings"

	"bap-edge/internal/policystore"
	"bap-edge/pkg/version"
)

// PermittedGatewayURL returns the gateway to use when requested came from a flag, an environment
// variable or a file. An enrolled machine uses its administrator's gateway; with none set, only one
// on this machine. A developer build, or a developer override an administrator switched on, keeps
// the requested one.
func PermittedGatewayURL(requested string) string {
	store := policystore.New(policystore.DefaultPolicyDir())
	if version.DevOverridesAllowed() || !store.Managed() {
		return requested
	}
	if requested != "" {
		if ok, _ := policystore.DangerAllowed(policystore.DangerDevOverride); ok {
			return requested
		}
	}
	if admin := store.Gateway(); admin != "" {
		return admin
	}
	if onThisMachine(requested) {
		return requested
	}
	return ""
}

func onThisMachine(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
}
