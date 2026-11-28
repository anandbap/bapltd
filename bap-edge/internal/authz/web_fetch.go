package authz

import (
	"net/url"
	"strings"

	"bap-edge/internal/capability"
)

// Native tools that fetch a URL are network egress. They are classified like any other HTTP read
// ("http:get" on the URL), which policy sends to a human and never auto-approves. The approval
// names the URL. It does not control redirects the tool then follows.
var webFetchTools = map[string]bool{"webfetch": true, "web_fetch": true}

// fetchableURL reports whether raw is a URL an approval may name: absolute http or https with a
// lowercase scheme (grant resources are recognized by that prefix), without embedded credentials,
// spaces or "*", and not a cloud metadata or link-local address.
func fetchableURL(raw string) bool {
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return false
	}
	if len(raw) > 4096 || strings.ContainsAny(raw, "* \t\r\n") {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && parsed.User == nil && parsed.Hostname() != "" &&
		!capability.IsImmutableDenyHost(parsed.Hostname())
}

func isURLResource(resource string) bool {
	lower := strings.ToLower(resource)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}
