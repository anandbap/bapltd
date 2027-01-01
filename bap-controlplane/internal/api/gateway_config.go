package api

// What one gateway should protect, from the console's settings. It names each API's secret; the
// value stays on the gateway's machine and is never sent here.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"bap-layers/openapi"

	"bap-controlplane/internal/setup"
)

// setupAPI is one API in the console's "apis" section.
type setupAPI struct {
	Gateway     string              `json:"gateway"` // "" for the one shared gateway
	Name        string              `json:"name"`
	URL         string              `json:"url"`
	SecretName  string              `json:"secret_name"`
	TokenHeader string              `json:"token_header,omitempty"`
	Actions     map[string][]string `json:"actions"`
	Fields      map[string][]string `json:"fields,omitempty"`
}

type apiSettings struct {
	APIs []setupAPI `json:"apis"`
}

type gatewayAPIConfig struct {
	Name        string              `json:"name"`
	URL         string              `json:"url"`
	SecretName  string              `json:"secret_name"`
	TokenHeader string              `json:"token_header,omitempty"`
	Actions     map[string][]string `json:"actions"`
	Fields      map[string][]string `json:"fields,omitempty"`
}

type gatewayMCPConfig struct {
	Name     string `json:"name"`
	Resource string `json:"resource"`
	URL      string `json:"url"`
}

type gatewayConfigReply struct {
	Version    string             `json:"version"`
	APIs       []gatewayAPIConfig `json:"apis"`
	MCPServers []gatewayMCPConfig `json:"mcp_servers"`
}

var secretNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// The gateway serves these itself.
var reservedAPINames = openapi.Reserved

// ownSecretName matches the gateway's own credentials, which no setting may send to a backend.
func ownSecretName(name string) bool {
	return strings.HasPrefix(name, "BAP_") || strings.HasPrefix(name, "AWS_") || name == "GITHUB_TOKEN" || name == "GH_TOKEN"
}

// checkBackendURL accepts an https origin, or an http one on this machine.
func checkBackendURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return fmt.Errorf("the address must start with https:// and have no path, password or query (http only on localhost)")
	}
	return nil
}

func checkAPI(a setupAPI) error {
	if !gatewayIDPattern.MatchString(a.Name) || slices.Contains(reservedAPINames, a.Name) {
		return fmt.Errorf("%q cannot be an API name: use letters, numbers, dot, dash or underscore, and none of %v", a.Name, reservedAPINames)
	}
	if a.Gateway != "" && !gatewayIDPattern.MatchString(a.Gateway) {
		return fmt.Errorf("%s: %q is not a gateway name", a.Name, a.Gateway)
	}
	if err := checkBackendURL(a.URL); err != nil {
		return fmt.Errorf("%s: %w", a.Name, err)
	}
	if !secretNamePattern.MatchString(a.SecretName) || ownSecretName(a.SecretName) {
		return fmt.Errorf("%s: the secret name needs capital letters, numbers and underscores, and may not start with BAP_ or AWS_", a.Name)
	}
	if len(a.Actions) == 0 {
		return fmt.Errorf("%s needs at least one action", a.Name)
	}
	for action, patterns := range a.Actions {
		if action == "" || strings.ContainsAny(action, "* \t") || len(patterns) == 0 {
			return fmt.Errorf("%s: %q is not an action", a.Name, action)
		}
		for _, pattern := range patterns {
			if _, _, err := openapi.ParsePattern(pattern); err != nil {
				return fmt.Errorf("%s: %w", a.Name, err)
			}
		}
	}
	for action, names := range a.Fields {
		if len(a.Actions[action]) == 0 || len(names) == 0 {
			return fmt.Errorf("%s: fields must name an action of this API", a.Name)
		}
	}
	return nil
}

func checkAPIs(raw []byte) error {
	var list apiSettings
	if err := strictJSON(raw, &list); err != nil {
		return fmt.Errorf("the API list is not valid: %w", err)
	}
	seen := map[string]bool{}
	for _, a := range list.APIs {
		if err := checkAPI(a); err != nil {
			return err
		}
		if seen[a.Name] {
			return fmt.Errorf("two APIs are named %s", a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

// handleGatewayConfig answers a gateway with its own APIs and MCP servers. The shared token is one
// gateway, so it gets all of them.
func (s *Server) handleGatewayConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var wanted func(string) bool
	switch g := callingGateway(r); {
	case g != nil:
		wanted = func(gateway string) bool { return gateway == g.ID }
	case s.isAdminCaller(r):
		asked := r.URL.Query().Get("gateway")
		wanted = func(gateway string) bool { return gateway == asked }
	default:
		wanted = func(string) bool { return true }
	}

	reply := gatewayConfigReply{APIs: []gatewayAPIConfig{}, MCPServers: []gatewayMCPConfig{}}
	if section, ok := s.setup.Get(setup.APIs); ok {
		// Settings that no longer pass are not served, so the gateway keeps what it had.
		var list apiSettings
		if err := checkAPIs(section.Data); err != nil || json.Unmarshal(section.Data, &list) != nil {
			writeError(w, http.StatusInternalServerError, "The API settings cannot be read")
			return
		}
		for _, a := range list.APIs {
			if wanted(a.Gateway) {
				reply.APIs = append(reply.APIs, gatewayAPIConfig{Name: a.Name, URL: a.URL, SecretName: a.SecretName,
					TokenHeader: a.TokenHeader, Actions: a.Actions, Fields: a.Fields})
			}
		}
	}
	if cfg := s.mcpSettings(); cfg != nil {
		for _, res := range cfg.Resources {
			// A server with no backend here is set up on the gateway itself.
			if res.Backend != "" && wanted(res.Gateway) {
				reply.MCPServers = append(reply.MCPServers, gatewayMCPConfig{Name: res.Name, Resource: res.Resource, URL: res.Backend})
			}
		}
	}
	data, err := json.Marshal(reply)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum := sha256.Sum256(data)
	reply.Version = hex.EncodeToString(sum[:])
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, reply)
}
