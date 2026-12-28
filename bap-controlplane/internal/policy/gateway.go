package policy

import (
	"fmt"
	"strings"
)

// Gateway is the gateway an administrator set for enrolled machines, signed with the policy key so a
// machine can tell it from an address written into its cache.
type Gateway struct {
	URL       string `json:"url"`
	Signature string `json:"signature"`
}

// GatewayPayload is the exact byte string that is signed. Keep it equal to
// bap-edge/internal/policystore.GatewayPayload.
func GatewayPayload(asset, url string) []byte {
	return []byte(fmt.Sprintf("bap-gateway-v1\nasset=%s\nurl=%s\n", asset, url))
}

// SignedGateway signs url for one machine, or returns nil when there is nothing to sign.
func (s *Store) SignedGateway(asset, url string) *Gateway {
	s.mu.RLock()
	defer s.mu.RUnlock()
	url = strings.TrimRight(strings.TrimSpace(url), "/")
	if s.signer == nil || asset == "" || url == "" || strings.ContainsAny(url, "\r\n") {
		return nil
	}
	return &Gateway{URL: url, Signature: s.signer.Sign(GatewayPayload(asset, url))}
}
