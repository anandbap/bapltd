package main

// Without --apis, the gateway asks the control plane which APIs and MCP servers it protects, and
// asks again every pullEvery. Until the first answer it refuses every call. After that a control
// plane that is down changes nothing. Secrets stay on this machine: only their names come over.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const pullEvery = 15 * time.Second

type pulledAPI struct {
	Name        string              `json:"name"`
	URL         string              `json:"url"`
	SecretName  string              `json:"secret_name"`
	TokenHeader string              `json:"token_header,omitempty"`
	Actions     map[string][]string `json:"actions"`
	Fields      map[string][]string `json:"fields,omitempty"`
}

type pulledMCP struct {
	Name     string `json:"name"`
	Resource string `json:"resource"` // what clients call, at this gateway
	URL      string `json:"url"`      // the MCP server behind it
}

type gatewayConfig struct {
	Version    string      `json:"version"`
	APIs       []pulledAPI `json:"apis"`
	MCPServers []pulledMCP `json:"mcp_servers"`
}

type apiStatus struct {
	Name              string `json:"name"`
	CredentialPresent bool   `json:"credential_present"`
	Problem           string `json:"problem,omitempty"`
}

// apiTable serves the latest settings. It is swapped whole, so a request sees one version.
type apiTable struct{ current atomic.Pointer[http.ServeMux] }

func (t *apiTable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mux := t.current.Load()
	if mux == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "This gateway has no settings yet."})
		return
	}
	mux.ServeHTTP(w, r)
}

type gatewayState struct {
	cfg   GatewayConfig
	table *apiTable
	// changed is signalled when what this gateway serves changes, so that it reports at once.
	changed chan struct{}

	mu          sync.Mutex
	fingerprint [sha256.Size]byte
	statuses    []apiStatus
	listed      []apiConfig
}

func newGatewayState(cfg GatewayConfig, table *apiTable) *gatewayState {
	return &gatewayState{cfg: cfg, table: table, changed: make(chan struct{}, 1)}
}

// pullsConfig reports whether this gateway takes its list from the control plane. A file or a
// backend flag wins.
func pullsConfig(cfg GatewayConfig, apisFile string) bool {
	return apisFile == "" && cfg.BackendURL == "" && cfg.ControlPlane != "" && cfg.GatewayToken != ""
}

func pullConfig(ctx context.Context, client *http.Client, base, token string) (gatewayConfig, error) {
	var out gatewayConfig
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/gateway/config", nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("X-BAP-Gateway-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("the control plane answered %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("the settings cannot be read: %w", err)
	}
	if out.Version == "" {
		return out, fmt.Errorf("the settings have no version")
	}
	return out, nil
}

// apply builds a new table from cfg and swaps it in. One API or server that cannot be served is
// left out, or answers 503, and the others work.
func (g *gatewayState) apply(cfg gatewayConfig, secret func(string) (string, error)) []apiStatus {
	g.mu.Lock()
	defer g.mu.Unlock()

	tokens := make([]string, len(cfg.APIs))
	missing := make([]error, len(cfg.APIs))
	for i, a := range cfg.APIs {
		if ownSecret(a.SecretName) {
			missing[i] = fmt.Errorf("the secret name %q is not allowed", a.SecretName)
			continue
		}
		tokens[i], missing[i] = secret(a.SecretName)
	}
	// Rebuilding drops the connections to the backends, so it happens only on a change.
	raw, err := json.Marshal([]any{cfg, tokens})
	if err != nil {
		log.Printf("[bap-gateway] settings: %v", err)
		return slices.Clone(g.statuses)
	}
	fingerprint := sha256.Sum256(raw)
	if g.table.current.Load() != nil && fingerprint == g.fingerprint {
		return slices.Clone(g.statuses)
	}

	set := &apiSet{}
	statuses := []apiStatus{}
	seen := map[string]bool{}
	for i, a := range cfg.APIs {
		status := apiStatus{Name: a.Name, CredentialPresent: missing[i] == nil}
		var refused error
		switch {
		case slices.Contains(reservedAPIPrefixes, a.Name):
			refused = fmt.Errorf("the name %q is reserved", a.Name)
		case seen[a.Name]:
			refused = fmt.Errorf("another API has this name")
		case ownSecret(a.SecretName) || !secretNamePattern.MatchString(a.SecretName):
			status.CredentialPresent = false
			refused = fmt.Errorf("the secret name %q is not allowed", a.SecretName)
		default:
			off := ""
			if missing[i] != nil {
				off = "This API is off: its secret is not on this gateway."
				status.Problem = off
			}
			refused = set.add(apiConfig{Name: a.Name, URL: a.URL, TokenEnv: a.SecretName, TokenHeader: a.TokenHeader,
				Actions: a.Actions, Fields: a.Fields}, tokens[i], off)
		}
		if refused != nil {
			status.Problem = refused.Error()
		}
		seen[a.Name] = true
		statuses = append(statuses, status)
	}

	mux := http.NewServeMux()
	set.mount(mux, g.cfg)
	taken := map[string]bool{}
	for _, m := range cfg.MCPServers {
		status := apiStatus{Name: m.Name, CredentialPresent: true}
		if err := mountMCP(mux, g.cfg, m, taken); err != nil {
			status.Problem = err.Error()
		}
		statuses = append(statuses, status)
	}

	g.table.current.Store(mux)
	g.fingerprint, g.statuses, g.listed = fingerprint, statuses, set.configs
	for _, s := range statuses {
		if s.Problem != "" {
			log.Printf("[bap-gateway] %s: %s", s.Name, s.Problem)
		}
	}
	log.Printf("[bap-gateway] Settings from the control plane: %d operations, %d MCP servers", len(set.routes), len(taken))
	select {
	case g.changed <- struct{}{}:
	default:
	}
	return slices.Clone(statuses)
}

// mountMCP mounts one server. A path the gateway serves itself, or one already taken, is refused,
// because a second handler for it would stop the gateway.
func mountMCP(mux *http.ServeMux, cfg GatewayConfig, m pulledMCP, taken map[string]bool) error {
	res, err := url.Parse(m.Resource)
	if err != nil || !canonicalAPIPath(res.Path) || res.Path == "/" {
		return fmt.Errorf("the address needs a plain path, such as https://host/mcp")
	}
	first, _, _ := strings.Cut(res.Path[1:], "/")
	if slices.Contains(reservedAPIPrefixes, first) {
		return fmt.Errorf("the path /%s is reserved", first)
	}
	if taken[res.Path] {
		return fmt.Errorf("another MCP server uses the path %s", res.Path)
	}
	if err := mcpRoutes(mux, cfg, m.Resource, m.URL); err != nil {
		return err
	}
	taken[res.Path] = true
	return nil
}

// addTo puts what was pulled in the report. Before the first answer there is nothing to add.
func (g *gatewayState) addTo(report map[string]any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.table.current.Load() == nil {
		return
	}
	report["apis"] = listedAPIs(g.listed)
	report["api_status"] = slices.Clone(g.statuses)
}

// pull asks once and applies the answer.
func (g *gatewayState) pull(ctx context.Context, client *http.Client, base string, secret func(string) (string, error)) error {
	cfg, err := pullConfig(ctx, client, base, g.cfg.GatewayToken)
	if err != nil {
		return err
	}
	g.apply(cfg, secret)
	return nil
}

// run pulls now and then every period, until ctx ends. A failure is logged when it starts.
func (g *gatewayState) run(ctx context.Context, client *http.Client, secret func(string) (string, error), every time.Duration) {
	failing := false
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		err := g.pull(ctx, client, g.cfg.ControlPlane, secret)
		if err != nil && !failing {
			log.Printf("[bap-gateway] settings not received: %v", err)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
