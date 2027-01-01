package main

// Protects an MCP server (Streamable HTTP) for ordinary MCP clients, per the MCP authorization
// specification. The client signs in at the control plane and presents a short-lived bearer token.
// Every request is checked with the control plane, so a removed rule or a fleet freeze takes effect
// at once. The MCP server never sees the client's token.
//
// Off unless --mcp-resource and --mcp-backend are set. It does not touch the grant routes.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"bap-gateway/internal/httptransport"
)

const (
	mcpTokenPrefix = "bap_mcp_"
	maxMCPBody     = 1 << 20
	mcpCallTime    = 5 * time.Minute
)

// mcpAnswer is what the control plane says about a token.
type mcpAnswer struct {
	Active  bool   `json:"active"`
	Allowed bool   `json:"bap_allowed"`
	Aud     string `json:"aud"`
	User    string `json:"username"`
	Subject string `json:"sub"`
	Client  string `json:"client_id"`
	Scope   string `json:"scope"`
	Reason  string `json:"bap_reason"`
}

func askAboutMCPToken(cfg GatewayConfig, token, tool string, about ...url.Values) (*mcpAnswer, error) {
	form := url.Values{"token": {token}}
	if tool != "" {
		form.Set("bap_action", tool)
	}
	for _, values := range about {
		for name := range values {
			form.Set(name, values.Get(name))
		}
	}
	req, err := http.NewRequest(http.MethodPost, cfg.ControlPlane+"/oauth2/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-BAP-Gateway-Token", cfg.GatewayToken)
	req.Header.Set("Authorization", "Bearer "+cfg.GatewayToken)
	resp, err := httptransport.New(8 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out mcpAnswer
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
		return nil, fmt.Errorf("control plane answered HTTP %d", resp.StatusCode)
	}
	return &out, nil
}

// Methods any signed-in client may call. Everything else needs a token for every tool, so that a
// person held to some tools cannot read resources or prompts around them.
var openMCPMethods = map[string]bool{"initialize": true, "ping": true, "tools/list": true, "server/discover": true}

// checkMCPBody returns the body to forward and the tools it calls. The body is rebuilt from what was
// read here, so the server behind cannot read a method or tool name differently from this check
// (duplicate or differently cased keys).
func checkMCPBody(raw []byte, everyTool bool) ([]byte, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var body any
	if err := dec.Decode(&body); err != nil {
		return nil, nil, errors.New("body is not JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("body holds more than one value")
	}
	messages, batch := body.([]any)
	if !batch {
		messages = []any{body}
	}
	if len(messages) == 0 || len(messages) > 20 {
		return nil, nil, errors.New("send between 1 and 20 messages")
	}
	var tools []string
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			return nil, nil, errors.New("not a JSON-RPC message")
		}
		method, isRequest := msg["method"].(string)
		if _, present := msg["method"]; present && !isRequest {
			return nil, nil, errors.New("method must be a string")
		}
		switch {
		case !isRequest: // the client's reply to a request from the server
		case method == "tools/call":
			params, _ := msg["params"].(map[string]any)
			name, _ := params["name"].(string)
			if name == "" {
				return nil, nil, errors.New("tools/call without a tool name")
			}
			tools = append(tools, name)
		case openMCPMethods[method] || strings.HasPrefix(method, "notifications/") || everyTool:
		default:
			return nil, nil, fmt.Errorf("this account may not call %s", method)
		}
	}
	out, err := json.Marshal(body)
	return out, tools, err
}

type mcpCallKey struct{}

func newCallID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "call-" + hex.EncodeToString(b), nil
}

func callNote(id string) string {
	if id == "" {
		return ""
	}
	return " call_id=" + id
}

// toolArguments returns the arguments of each tools/call, in the order checkMCPBody names the tools.
// The body is the rebuilt one, so this reads what the tool server will read.
func toolArguments(body []byte) []string {
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	_ = dec.Decode(&decoded)
	messages, batch := decoded.([]any)
	if !batch {
		messages = []any{decoded}
	}
	var out []string
	for _, m := range messages {
		msg, _ := m.(map[string]any)
		if msg["method"] != "tools/call" {
			continue
		}
		params, _ := msg["params"].(map[string]any)
		args, _ := json.Marshal(params["arguments"])
		out = append(out, string(args))
	}
	return out
}

type mcpCaller struct{}

func contextWithCaller(r *http.Request, who *mcpAnswer) context.Context {
	return context.WithValue(r.Context(), mcpCaller{}, who)
}

// mcpRoutes mounts the protected server at the path of its resource URL, with its RFC 9728 metadata.
func mcpRoutes(mux *http.ServeMux, cfg GatewayConfig, resource, backend string) error {
	res, err := url.Parse(resource)
	if err != nil || res.Host == "" || len(res.Path) < 2 || strings.HasSuffix(res.Path, "/") || res.RawQuery != "" || res.Fragment != "" || strings.ContainsAny(res.Path, "{}") {
		return fmt.Errorf("mcp-resource must be a URL with a path, such as https://host/mcp")
	}
	target, err := url.Parse(backend)
	if err != nil || target.Host == "" || target.User != nil || (target.Scheme != "http" && target.Scheme != "https") {
		return fmt.Errorf("mcp-backend must be an HTTP(S) URL")
	}
	if len(cfg.GatewayToken) < 16 {
		return fmt.Errorf("protecting an MCP server needs BAP_GATEWAY_TOKEN, shared with the control plane")
	}
	metadataPath := "/.well-known/oauth-protected-resource" + res.Path
	metadataURL := res.Scheme + "://" + res.Host + metadataPath

	mux.HandleFunc(metadataPath, func(w http.ResponseWriter, r *http.Request) {
		issuer, err := issuerFor(cfg).issuerID(cfg)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "issuer unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"resource": resource, "authorization_servers": []string{issuer}, "bearer_methods_supported": []string{"header"},
		})
	})

	proxy := &httputil.ReverseProxy{
		Transport:     backendTransport(),
		FlushInterval: -1, // server-sent events
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.URL.Path, p.Out.URL.RawPath = target.Scheme, target.Host, target.Path, ""
			p.Out.URL.RawQuery = ""
			p.Out.Host = target.Host
			// The client's token stays here (no passthrough), and only the gateway says who is calling.
			for h := range p.Out.Header {
				if h == "Authorization" || h == "Cookie" || strings.HasPrefix(strings.ToLower(h), "x-bap-") {
					p.Out.Header.Del(h)
				}
			}
			if who, ok := p.In.Context().Value(mcpCaller{}).(*mcpAnswer); ok {
				p.Out.Header.Set("X-BAP-User", who.User)
				p.Out.Header.Set("X-BAP-Subject", who.Subject)
				p.Out.Header.Set("X-BAP-Client", who.Client)
			}
			if id, ok := p.In.Context().Value(mcpCallKey{}).(string); ok {
				p.Out.Header.Set("X-BAP-Call-ID", id)
			}
			p.Out.Header.Del("DPoP")
			if cfg.BackendToken != "" {
				p.Out.Header.Set("X-BAP-Backend-Token", cfg.BackendToken)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "MCP server unavailable"})
		},
	}

	mux.HandleFunc(res.Path, func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, code, description string) {
			v := `Bearer resource_metadata="` + metadataURL + `"`
			if code != "" {
				v += `, error="` + code + `"`
			}
			w.Header().Set("WWW-Authenticate", v)
			writeJSON(w, status, map[string]string{"error": description})
		}
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !(strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "DPoP")) || !strings.HasPrefix(token, mcpTokenPrefix) {
			refuse(http.StatusUnauthorized, "", "sign in required")
			return
		}
		// For a key-bound token the control plane checks the client's proof of this request.
		proof := url.Values{"bap_dpop": {r.Header.Get("DPoP")}, "bap_htm": {r.Method}}
		who, err := askAboutMCPToken(cfg, token, "", proof)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the token could not be checked; access denied"})
			return
		}
		// The token must have been issued for this server.
		if !who.Active || who.Aud != resource {
			refuse(http.StatusUnauthorized, "invalid_token", "token is not valid here")
			return
		}
		callID := ""
		everyTool := false
		for _, t := range strings.Fields(who.Scope) {
			everyTool = everyTool || t == "*"
		}
		switch r.Method {
		case http.MethodGet, http.MethodDelete:
		case http.MethodPost:
			if r.Header.Get("Content-Encoding") != "" {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "compressed requests are not accepted"})
				return
			}
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBody))
			if err != nil {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request too large"})
				return
			}
			body, tools, err := checkMCPBody(raw, everyTool)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
				return
			}
			callDigest := ""
			if len(tools) > 0 {
				// One ID ties this request's entry in the log to what the tool server receives.
				if callID, err = newCallID(); err != nil {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the call could not be checked; access denied"})
					return
				}
				callDigest = operationDigest([]byte(resource), body)
			}
			args := toolArguments(body)
			for i, tool := range tools {
				about := url.Values{"bap_call_id": {callID}, "bap_fields": {args[i]}, "bap_request_digest": {callDigest}}
				if len(tools) > 1 {
					about.Set("bap_batched", "true")
				}
				call, err := askAboutMCPToken(cfg, token, tool, proof, about)
				if err != nil {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the call could not be checked; access denied"})
					return
				}
				if !call.Active || !call.Allowed {
					refuse(http.StatusForbidden, "insufficient_scope", "not allowed: "+call.Reason)
					return
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		// A tool call or an event stream outlives the server's ordinary write timeout.
		// An expired read deadline would cancel the request while the server is still working.
		control := http.NewResponseController(w)
		_ = control.SetReadDeadline(time.Now().Add(mcpCallTime))
		_ = control.SetWriteDeadline(time.Now().Add(mcpCallTime))
		if !beginGatewayCall(w, cfg, "", who.Subject, who.Client, r.URL.Path, r.Method) {
			return
		}
		started := time.Now()
		observed := &backendResponse{ResponseWriter: w}
		if callID != "" {
			// A client's own x-bap- headers are dropped by the proxy, which then sets this one.
			r = r.WithContext(context.WithValue(r.Context(), mcpCallKey{}, callID))
		}
		// Deferred: cutting a stream ends the proxy with a panic that the server recovers.
		defer func() {
			status := observed.status
			if status == 0 {
				status = http.StatusOK
			}
			emitGatewayAudit(cfg, "", who.Subject, who.Client, r.URL.Path, r.Method, "allow",
				fmt.Sprintf("MCP handler returned HTTP %d%s", status, callNote(callID)), time.Since(started).Milliseconds(), status)
		}()
		watched, stop := watchMCPCall(contextWithCaller(r, who), cfg, token, resource)
		defer stop()
		proxy.ServeHTTP(observed, r.WithContext(watched))
	})
	return nil
}
