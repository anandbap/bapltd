package main

// Protected APIs from a config file (--apis). The file names each backend and maps method and path
// patterns to action names, so an operator protects a new API without writing code:
//
//	{"apis": [{
//	  "name": "orders-api",
//	  "url": "http://orders.internal:9000",
//	  "token_env": "ORDERS_API_TOKEN",
//	  "actions": {
//	    "orders.read":   ["GET /orders", "GET /orders/*"],
//	    "orders.refund": ["POST /orders/*/refund"]
//	  }
//	}]}
//
// "*" stands for exactly one path segment. A request that matches no pattern is refused: there is no
// default action and no pass-through.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"

	"bap-layers/openapi"
)

type apiConfig struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// TokenEnv names the environment variable holding the credential the gateway sends to the backend.
	TokenEnv string `json:"token_env"`
	// TokenHeader is the header it is sent in. Default: Authorization, as "Bearer <token>".
	TokenHeader string              `json:"token_header,omitempty"`
	Actions     map[string][]string `json:"actions"`
	// Fields names, per action, the body fields the control plane compares with its call rules.
	Fields map[string][]string `json:"fields,omitempty"`
}

type apiRoute struct {
	api      string
	action   string
	method   string
	segments []string
	proxy    http.Handler
	fields   []string
	// off says why this route cannot serve, or is empty.
	off string
}

// apiSet is one version of the protected APIs.
type apiSet struct {
	routes []apiRoute
	// configs is what was loaded, for the report to the control plane.
	configs []apiConfig
}

// Paths the gateway serves itself. A configured pattern may not reach into them.
var reservedAPIPrefixes = openapi.Reserved

func loadAPIs(file string, getenv func(string) string) (*apiSet, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("apis: %w", err)
	}
	var doc struct {
		APIs []apiConfig `json:"apis"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("apis: %s: %w", file, err)
	}
	if len(doc.APIs) == 0 {
		return nil, fmt.Errorf("apis: %s defines no APIs", file)
	}
	t := &apiSet{}
	for _, a := range doc.APIs {
		token := strings.TrimSpace(getenv(a.TokenEnv))
		if a.TokenEnv == "" || token == "" {
			return nil, fmt.Errorf("apis: %s: token_env must name an environment variable that holds the backend's credential", a.Name)
		}
		if err := t.add(a, token, ""); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// add checks one API and takes all of its routes, or none. off, when set, is why it cannot serve.
func (t *apiSet) add(a apiConfig, token, off string) error {
	if a.Name == "" || len(a.Actions) == 0 {
		return fmt.Errorf("apis: every API needs a name and at least one action")
	}
	target, err := url.Parse(a.URL)
	if err != nil || target.Host == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" ||
		(target.Path != "" && target.Path != "/") || (target.Scheme != "http" && target.Scheme != "https") {
		return fmt.Errorf("apis: %s: url must be an HTTP(S) origin without path, credentials or query", a.Name)
	}
	header, value := a.TokenHeader, token
	if header == "" || strings.EqualFold(header, "Authorization") {
		header, value = "Authorization", "Bearer "+token
	}
	for action, names := range a.Fields {
		if len(a.Actions[action]) == 0 || len(names) == 0 {
			return fmt.Errorf("apis: %s: fields must name an action of this API and at least one field", a.Name)
		}
	}
	proxy := apiProxy(target, header, value)
	actions := make([]string, 0, len(a.Actions))
	for action := range a.Actions {
		actions = append(actions, action)
	}
	sort.Strings(actions)
	routes := append([]apiRoute(nil), t.routes...)
	for _, action := range actions {
		if action == "" || strings.ContainsAny(action, "* \t") {
			return fmt.Errorf("apis: %s: invalid action name %q", a.Name, action)
		}
		for _, pattern := range a.Actions[action] {
			route, err := parseAPIPattern(pattern)
			if err != nil {
				return fmt.Errorf("apis: %s: %s: %w", a.Name, action, err)
			}
			route.api, route.action, route.proxy, route.fields, route.off = a.Name, action, proxy, a.Fields[action], off
			// Two patterns that can match one request would make the action depend on their order.
			for _, other := range routes {
				if route.overlaps(other) {
					return fmt.Errorf("apis: %q (%s) and %s /%s (%s) can match the same request",
						pattern, action, other.method, strings.Join(other.segments, "/"), other.action)
				}
			}
			routes = append(routes, route)
		}
	}
	t.routes, t.configs = routes, append(t.configs, a)
	return nil
}

func parseAPIPattern(pattern string) (apiRoute, error) {
	method, segments, err := openapi.ParsePattern(pattern)
	return apiRoute{method: method, segments: segments}, err
}

func (r apiRoute) overlaps(o apiRoute) bool {
	return openapi.Overlaps(r.method, r.segments, o.method, o.segments)
}

// canonicalAPIPath accepts only paths that the gateway and any backend will read the same way.
func canonicalAPIPath(p string) bool { return openapi.CanonicalPath(p) }

func (t *apiSet) match(method, escapedPath string) (apiRoute, bool) {
	if !canonicalAPIPath(escapedPath) || escapedPath == "/" {
		return apiRoute{}, false
	}
	segments := strings.Split(escapedPath[1:], "/")
next:
	for _, r := range t.routes {
		if r.method != method || len(r.segments) != len(segments) {
			continue
		}
		for i, s := range r.segments {
			if s != "*" && s != segments[i] {
				continue next
			}
		}
		return r, true
	}
	return apiRoute{}, false
}

func apiProxy(target *url.URL, header, value string) http.Handler {
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = backendTransport()
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		director(r)
		// The backend gets its own credential and never the agent's grant or proofs.
		for _, h := range []string{"Authorization", "DPoP", "Signature", "Signature-Input", "X-BAP-Presenter-Proof",
			"X-BAP-Gateway-Token", "X-BAP-Admin-Token", "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
			r.Header.Del(h)
		}
		r.Header.Set(header, value)
		r.Host = target.Host
	}
	proxy.ErrorHandler = backendUnavailable
	return proxy
}

// mount serves the configured APIs, each behind pepGuard with the action its pattern names.
func (t *apiSet) mount(mux *http.ServeMux, cfg GatewayConfig) {
	mux.HandleFunc("/.well-known/bap-operation", t.handleOperation)
	mux.HandleFunc("/.well-known/bap-apis", t.handleList)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		route, ok := t.match(r.Method, r.URL.EscapedPath())
		if !ok {
			emitGatewayAudit(cfg, "", "unknown", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED: no action is configured for this method and path", 0, 403)
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "Forbidden", "gateway": "bap-gateway-pep", "pep_decision": "DENY",
				"message": "No action is configured for this method and path.",
			})
			return
		}
		if route.off != "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": route.off})
			return
		}
		routed := cfg
		routed.Derive = func(string, string) (string, string) { return route.action, r.URL.EscapedPath() }
		routed.Fields = route.fields
		pepGuard(routed, route.proxy.ServeHTTP)(w, r)
	})
}

// handleOperation tells a client which grant a request will need. It decides nothing.
func (t *apiSet) handleOperation(w http.ResponseWriter, r *http.Request) {
	method := strings.ToUpper(r.URL.Query().Get("method"))
	p, query, hasQuery := strings.Cut(r.URL.Query().Get("path"), "?")
	route, ok := t.match(method, p)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no action is configured for this method and path"})
		return
	}
	resource := p
	if hasQuery && query != "" {
		resource += "?" + query
	}
	writeJSON(w, http.StatusOK, map[string]string{"api": route.api, "action": route.action, "resource": resource})
}

// handleList names the protected operations, without backend addresses, so an agent can be told what exists.
func (t *apiSet) handleList(w http.ResponseWriter, r *http.Request) {
	type op struct {
		API    string `json:"api"`
		Action string `json:"action"`
		Method string `json:"method"`
		Path   string `json:"path"`
	}
	out := []op{}
	for _, route := range t.routes {
		out = append(out, op{route.api, route.action, route.method, "/" + strings.Join(route.segments, "/")})
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": out})
}
