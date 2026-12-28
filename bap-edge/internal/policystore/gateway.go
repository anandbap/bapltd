package policystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Gateway is the gateway the enrolled control plane's administrator set, signed with its policy key.
type Gateway struct {
	URL       string `json:"url"`
	Signature string `json:"signature"`
}

// GatewayPayload is the exact byte string that is signed. Keep it equal to
// bap-controlplane/internal/policy.GatewayPayload.
func GatewayPayload(asset, url string) []byte {
	return []byte(fmt.Sprintf("bap-gateway-v1\nasset=%s\nurl=%s\n", asset, url))
}

func (s *Store) gatewayPath() string { return filepath.Join(s.directory, "gateway.json") }

func (s *Store) verifiedGateway(g Gateway) bool {
	pin, ok := s.LoadPin()
	return ok && g.URL != "" && verifyEd25519(pin, GatewayPayload(pin.AssetID, g.URL), g.Signature)
}

// storeGateway keeps what the last sync said. No gateway, or one that does not verify, removes it.
// shortcut: an earlier address the administrator signed can be put back by hand; add an expiry if
// retiring a gateway ever has to be forced.
func (s *Store) storeGateway(g *Gateway) {
	if g == nil || !s.verifiedGateway(*g) {
		_ = os.Remove(s.gatewayPath())
		return
	}
	if data, err := json.Marshal(g); err == nil {
		_ = writeCacheFile(s.gatewayPath(), data)
	}
}

// Gateway is the administrator's gateway, or "" when none is set or the stored one does not verify.
func (s *Store) Gateway() string {
	data, err := os.ReadFile(s.gatewayPath())
	var g Gateway
	if err != nil || json.Unmarshal(data, &g) != nil || !s.verifiedGateway(g) {
		return ""
	}
	return g.URL
}
