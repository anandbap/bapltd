// Package trustdomain is the one place the SPIFFE trust domain is decided. Every identity this
// component builds uses it, so an installation has exactly one trust domain.
package trustdomain

import "os"

// Default is used when BAP_TRUST_DOMAIN is not set.
const Default = "bap.internal"

// Domain returns the trust domain: BAP_TRUST_DOMAIN, else Default.
func Domain() string {
	if v := os.Getenv("BAP_TRUST_DOMAIN"); v != "" {
		return v
	}
	return Default
}
