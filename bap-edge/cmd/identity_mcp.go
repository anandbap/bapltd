package cmd

// `bapedge identity mcp` is a stdio MCP server that gives any agent one way to call APIs behind a BAP
// gateway. For each call it asks the gateway which operation the request is, gets a one-use grant for
// that operation as the calling agent instance, has the identity service sign the request, and sends
// it. It holds no credential of its own and decides nothing: a refusal comes from the control plane
// or the gateway.

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"bap-edge/internal/httptransport"
	"bap-edge/internal/identityd"
)

type bapRequester struct {
	addr    string
	gateway string
	logFile string
	client  *http.Client
}

func identityMCP(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("identity mcp", flag.ContinueOnError)
	gateway := fs.String("gateway", os.Getenv("BAP_GATEWAY_URL"), "Base URL of the BAP gateway, for example http://127.0.0.1:8081")
	addrFlag := fs.String("addr", "", "Identity service address (default: $"+identityd.AddrEnv+" or the address file)")
	logFile := fs.String("log", "", "Append one JSON line per call to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := url.Parse(strings.TrimRight(*gateway, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.Path != "" || (base.Scheme != "http" && base.Scheme != "https") {
		return errors.New("--gateway must be the gateway's origin, for example http://127.0.0.1:8081")
	}
	b := &bapRequester{
		addr: identityAddr(*addrFlag), gateway: base.String(), logFile: *logFile,
		client: &http.Client{Timeout: 30 * time.Second, Transport: httptransport.Hybrid(nil),
			// A signed request is for one URL. It is not re-sent wherever a response points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	return b.serve(stdin, stdout)
}

func (b *bapRequester) serve(stdin io.Reader, stdout io.Writer) error {
	in := bufio.NewScanner(stdin)
	in.Buffer(make([]byte, 64<<10), 8<<20)
	out := json.NewEncoder(stdout)
	for in.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
				Name            string `json:"name"`
				Arguments       struct {
					Method string `json:"method"`
					Path   string `json:"path"`
					Body   string `json:"body"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(in.Bytes(), &msg) != nil || len(msg.ID) == 0 {
			continue // notifications need no reply
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID}
		text := func(s string, isError bool) {
			reply["result"] = map[string]any{"isError": isError, "content": []map[string]string{{"type": "text", "text": s}}}
		}
		switch msg.Method {
		case "initialize":
			version := msg.Params.ProtocolVersion
			if version == "" {
				version = "2025-03-26"
			}
			reply["result"] = map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]string{"name": "bap", "version": "1"}}
		case "ping":
			reply["result"] = map[string]any{}
		case "tools/list":
			reply["result"] = map[string]any{"tools": bapTools()}
		case "tools/call":
			switch msg.Params.Name {
			case "bap_request":
				text(b.request(msg.Params.Arguments.Method, msg.Params.Arguments.Path, msg.Params.Arguments.Body), false)
			case "bap_list":
				text(b.list(), false)
			default:
				text("unknown tool "+msg.Params.Name, true)
			}
		default:
			reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		if err := out.Encode(reply); err != nil {
			return err
		}
	}
	return in.Err()
}

func bapTools() []map[string]any {
	str := func(desc string) map[string]string { return map[string]string{"type": "string", "description": desc} }
	return []map[string]any{
		{"name": "bap_list", "description": "List the company API operations available through BAP (method and path).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "bap_request", "description": "Call a company API through BAP. Access is decided per call; a refusal is final.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"method", "path"}, "properties": map[string]any{
				"method": str("HTTP method, for example GET"),
				"path":   str("Path on the API, for example /orders/1001"),
				"body":   str("JSON request body, for methods that take one"),
			}}},
	}
}

func (b *bapRequester) list() string {
	resp, err := b.client.Get(b.gateway + "/.well-known/bap-apis")
	if err != nil {
		return "ERROR: the gateway is not reachable: " + err.Error()
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return string(data)
}

func (b *bapRequester) request(method, path, body string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	start := time.Now()
	outcome, action, detail := b.do(method, path, body)
	if b.logFile != "" {
		if f, err := os.OpenFile(b.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_ = json.NewEncoder(f).Encode(map[string]any{"method": method, "path": path, "action": action,
				"outcome": outcome, "detail": detail, "ms": time.Since(start).Milliseconds()})
			_ = f.Close()
		}
	}
	return outcome + ": " + detail
}

func (b *bapRequester) do(method, path, body string) (outcome, action, detail string) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "ERROR", "", "path must start with a single /"
	}
	target, err := url.Parse(b.gateway + path)
	if err != nil || target.Fragment != "" {
		return "ERROR", "", "path is not a valid URL path"
	}

	resp, err := b.client.Get(b.gateway + "/.well-known/bap-operation?" + url.Values{"method": {method}, "path": {path}}.Encode())
	if err != nil {
		return "ERROR", "", "the gateway is not reachable: " + err.Error()
	}
	var op struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&op)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeErr != nil || op.Action == "" {
		return "REFUSED", "", fmt.Sprintf("%s %s is not an operation this gateway protects, so it is not allowed", method, path)
	}

	data, err := identityd.Do(b.addr, "/v1/grant", map[string]any{"action": op.Action, "resource": op.Resource, "max_uses": 1})
	if err != nil {
		return "REFUSED", op.Action, "no grant was issued: " + err.Error()
	}
	var granted struct {
		Grant struct {
			Token string `json:"token"`
		} `json:"grant"`
	}
	if json.Unmarshal(data, &granted) != nil || granted.Grant.Token == "" {
		return "ERROR", op.Action, "the identity service returned no grant token"
	}

	present := identityd.PresentRequest{Method: method, URL: target.String(), Token: granted.Grant.Token}
	if body != "" {
		present.BodyB64 = base64.StdEncoding.EncodeToString([]byte(body))
		present.Headers = map[string]string{"Content-Type": "application/json"}
	}
	signed, err := identityd.Do(b.addr, "/v1/present", present)
	if err != nil {
		return "REFUSED", op.Action, "the request was not signed: " + err.Error()
	}
	var headers map[string]string
	if err := json.Unmarshal(signed, &headers); err != nil {
		return "ERROR", op.Action, "the identity service returned unreadable headers"
	}

	req, err := http.NewRequest(method, target.String(), strings.NewReader(body))
	if err != nil {
		return "ERROR", op.Action, err.Error()
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	out, err := b.client.Do(req)
	if err != nil {
		return "ERROR", op.Action, "the gateway is not reachable: " + err.Error()
	}
	defer out.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(out.Body, 256<<10))
	detail = fmt.Sprintf("HTTP %d: %s", out.StatusCode, strings.TrimSpace(string(reply)))
	switch {
	case out.StatusCode == http.StatusUnauthorized || out.StatusCode == http.StatusForbidden:
		return "REFUSED", op.Action, detail
	case out.StatusCode >= 400:
		return "ERROR", op.Action, detail
	}
	return "ALLOWED", op.Action, detail
}
