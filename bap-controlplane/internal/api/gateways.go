package api

// Each gateway has its own credential and its own list of resources (backlog B14).
//
// BAP_GATEWAYS_FILE names a JSON file only the control plane's operator can write:
//
//	{"gateways":[{"id":"payments","key_sha256":"<hex SHA-256 of the gateway's BAP_GATEWAY_TOKEN>",
//	              "resources":["urn:bap:gateway:payments"],"revoked":false}]}
//
// An administrator can keep this list in the console instead. It is read on every request, so
// revoking a gateway takes effect at once. With neither, the one shared BAP_GATEWAY_TOKEN works as
// before.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/setup"
)

type registeredGateway struct {
	ID        string   `json:"id"`
	KeySHA256 string   `json:"key_sha256"`
	Resources []string `json:"resources"`
	Revoked   bool     `json:"revoked,omitempty"`
}

// serves reports whether a grant or token for resource belongs to this gateway.
func (g *registeredGateway) serves(resource string) bool {
	return slices.Contains(g.Resources, resource)
}

type gatewayContextKey struct{}

func gatewaysFile() string { return strings.TrimSpace(os.Getenv("BAP_GATEWAYS_FILE")) }

type gatewayList struct {
	Gateways []registeredGateway `json:"gateways"`
}

func parseGateways(data []byte) ([]registeredGateway, error) {
	var list gatewayList
	err := json.Unmarshal(data, &list)
	return list.Gateways, err
}

// gatewaysRegistered reports whether gateways have credentials of their own.
func (s *Server) gatewaysRegistered() bool {
	source, _ := s.setupSource(setup.Gateways)
	return source != "none"
}

// gateways lists the registered gateways: the console's, or else the file's.
func (s *Server) gateways() ([]registeredGateway, error) {
	switch source, path := s.setupSource(setup.Gateways); source {
	case "console":
		section, _ := s.setup.Get(setup.Gateways)
		return parseGateways(section.Data)
	case "file":
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return parseGateways(data)
	}
	return nil, nil
}

// gatewayFor identifies the gateway that holds key. It returns false for an unknown or revoked key,
// and for every key while the registry cannot be read. The shared gateway has no resource list, so
// it is reported as nil.
func (s *Server) gatewayFor(key string) (*registeredGateway, bool) {
	if key == "" {
		return nil, false
	}
	if !s.gatewaysRegistered() {
		shared := strings.TrimSpace(os.Getenv("BAP_GATEWAY_TOKEN"))
		return nil, shared != "" && subtle.ConstantTimeCompare([]byte(key), []byte(shared)) == 1
	}
	gateways, err := s.gateways()
	if err != nil {
		log.Printf("[SECURITY] the gateway list cannot be used, so every gateway is refused: %v", err)
		return nil, false
	}
	sum := sha256.Sum256([]byte(key))
	presented := hex.EncodeToString(sum[:])
	for _, g := range gateways {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(strings.ToLower(g.KeySHA256))) == 1 {
			if g.Revoked || g.ID == "" {
				return nil, false
			}
			return &g, true
		}
	}
	return nil, false
}

func withGateway(r *http.Request, g *registeredGateway) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), gatewayContextKey{}, g))
}

// callingGateway is the registered gateway making this request, or nil for the shared token and for
// an administrator.
func callingGateway(r *http.Request) *registeredGateway {
	g, _ := r.Context().Value(gatewayContextKey{}).(*registeredGateway)
	return g
}

// gatewayServesGrant refuses a registered gateway a grant made for another one, before any use is
// spent. A token that does not verify is left to the normal path, which refuses it.
func (s *Server) gatewayServesGrant(r *http.Request, token string) bool {
	g := callingGateway(r)
	if g == nil {
		return true
	}
	claims, err := s.minter.Verify(token)
	if err != nil || g.serves(claims.Aud) {
		return true
	}
	s.auditGateway(g.ID, "DENY", "grant "+claims.GrantID+" is for another gateway ("+claims.Aud+")")
	return false
}

const wrongGatewayReason = "the grant is for another gateway"

// auditGateway records which gateway used a grant, or was refused one.
func (s *Server) auditGateway(gatewayID, decision, what string) {
	if s.auditStore == nil {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID: "gw-" + randomURLToken(12), Source: "controlplane-gateways", AgentID: gatewayID,
		Executable: "GatewayUse", FullCommand: "gateway " + gatewayID + ": " + what,
		Decision: decision, Reason: what, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}})
}

// auditAdminOnGatewayRoute makes emergency use of the administrator token on a gateway's route
// loud, once gateways have credentials of their own.
func (s *Server) auditAdminOnGatewayRoute(r *http.Request) {
	if !s.gatewaysRegistered() {
		return
	}
	log.Printf("[SECURITY] administrator credential used on gateway route %s from %s (emergency use only)", r.URL.Path, r.RemoteAddr)
	s.auditGateway("administrator", "ALLOW", "emergency use of the administrator credential on "+r.Method+" "+r.URL.Path)
}
