package cluster

// The client side of the cluster tests. It talks to a chosen node while signing every proof for the
// shared issuer, as a client behind a load balancer does.
//
// Anything that goes wrong in the harness itself (node unreachable, setup refused) fails the test at
// once, so that it can never be mistaken for a known gap.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	action   = "orders.read"
	resource = "/rpc/get_order"
	// useURL is the resource request a grant use is presented for. Nothing listens there: the test
	// asks the control plane to spend the grant, as the gateway does.
	useURL = "http://gateway:8081" + resource
)

var (
	b64    = base64.RawURLEncoding
	client = &http.Client{Timeout: 30 * time.Second}
	serial atomic.Int64
)

type cluster struct {
	nodes                    []string // base URL of each node
	lb                       string   // load balancer base URL
	issuer                   *url.URL // what every node calls itself
	adminToken, gatewayToken string
}

// connect reads the cluster from the environment and waits until every node answers.
func connect(t *testing.T) cluster {
	t.Helper()
	if os.Getenv("BAP_NODES") == "" {
		t.Skip("BAP_NODES is not set: these tests need a running cluster (see README.md)")
	}
	issuer, err := url.Parse(os.Getenv("BAP_ISSUER_URL"))
	if err != nil || issuer.Host == "" {
		t.Fatalf("BAP_ISSUER_URL must be the nodes' shared issuer: %v", err)
	}
	c := cluster{nodes: strings.Split(os.Getenv("BAP_NODES"), ","), lb: os.Getenv("BAP_LB"), issuer: issuer,
		adminToken: os.Getenv("BAP_ADMIN_TOKEN"), gatewayToken: os.Getenv("BAP_GATEWAY_TOKEN")}
	if len(c.nodes) < 2 || c.lb == "" || c.adminToken == "" || c.gatewayToken == "" {
		t.Fatal("need two or more BAP_NODES, BAP_LB, BAP_ADMIN_TOKEN and BAP_GATEWAY_TOKEN")
	}
	for _, node := range append([]string{c.lb}, c.nodes...) {
		var last error
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(500 * time.Millisecond) {
			resp, err := client.Get(node + "/health")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			last = err
			if time.Now().After(deadline) {
				t.Fatalf("%s did not become healthy: %v", node, last)
			}
		}
	}
	return c
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) json() map[string]any {
	out := map[string]any{}
	_ = json.Unmarshal(r.body, &out)
	return out
}

func (r reply) String() string {
	s := strings.Join(strings.Fields(string(r.body)), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return fmt.Sprintf("HTTP %d %s", r.status, s)
}

// do sends one request to a node. It returns an error only for a transport failure.
func (c cluster) do(node, method, path string, headers map[string]string, body string) (reply, error) {
	req, err := http.NewRequest(method, node+path, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	req.Host = c.issuer.Host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return reply{resp.StatusCode, resp.Header, raw}, err
}

func (c cluster) call(t *testing.T, node, method, path string, headers map[string]string, body string) reply {
	t.Helper()
	r, err := c.do(node, method, path, headers, body)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, node, path, err)
	}
	return r
}

func (c cluster) admin(t *testing.T, node, method, path string, in any) reply {
	t.Helper()
	body := ""
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
	}
	return c.call(t, node, method, path, map[string]string{"Content-Type": "application/json", "X-BAP-Admin-Token": c.adminToken}, body)
}

type key struct {
	priv ed25519.PrivateKey
	x    string
}

func newKey(t *testing.T) key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key{priv, b64.EncodeToString(pub)}
}

func (k key) std() string {
	return base64.StdEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

// proof is an RFC 9449 DPoP proof for one request; with a token it carries ath.
func (k key) proof(method, u, token string) string {
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	claims := map[string]any{"jti": b64.EncodeToString(jti), "htm": method, "htu": u, "iat": time.Now().Unix()}
	if token != "" {
		h := sha256.Sum256([]byte(token))
		claims["ath"] = b64.EncodeToString(h[:])
	}
	head, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "EdDSA",
		"jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": k.x}})
	body, _ := json.Marshal(claims)
	in := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	return in + "." + b64.EncodeToString(ed25519.Sign(k.priv, []byte(in)))
}

// unique is a name no other test or earlier run against the same cluster has used.
func unique(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), serial.Add(1))
}

// preRegister has a node issue a one-time enrolment code.
func (c cluster) preRegister(t *testing.T, node string) string {
	t.Helper()
	r := c.admin(t, node, "POST", "/api/v1/agents/pre-register", map[string]any{
		"app_id": "perf", "owner_email": "perf@example.test", "agent_name": "PerfAgent", "env_profile": "test",
		"permitted_scopes": []string{"orders.*", "/rpc*"}})
	code, _ := r.json()["one_time_code"].(string)
	if code == "" {
		code, _ = r.json()["code"].(string)
	}
	if r.status != http.StatusCreated || code == "" {
		t.Fatalf("pre-register on %s: %s", node, r)
	}
	return code
}

type workstation struct {
	key        key
	credential string
}

func (c cluster) redeem(t *testing.T, node, code string, k key) reply {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"one_time_code": code, "instance_id": unique("ws"),
		"hostname": "perf", "binary_hash": strings.Repeat("0", 64), "public_key": k.std()})
	return c.call(t, node, "POST", "/api/v1/agents/register-edge", map[string]string{"Content-Type": "application/json"}, string(raw))
}

// enroll enrols a workstation on a node and allows its agents the one test operation.
func (c cluster) enroll(t *testing.T, node string) workstation {
	t.Helper()
	ws := workstation{key: newKey(t)}
	r := c.redeem(t, node, c.preRegister(t, node), ws.key)
	ws.credential, _ = r.json()["session_token"].(string)
	if r.status != http.StatusOK || ws.credential == "" {
		t.Fatalf("register-edge on %s: %s", node, r)
	}
	c.allow(t, node)
	c.approveAgent(t, node, ws)
	return ws
}

// approveAgent plays the admin: only an approved program gets an identity. The first registration
// files the request.
func (c cluster) approveAgent(t *testing.T, node string, ws workstation) {
	t.Helper()
	k := newKey(t)
	registerURL := c.issuer.String() + "/api/v1/instances/register"
	raw, _ := json.Marshal(map[string]any{"definition": "perf-agent", "public_key": k.std(), "assurance_claim": "process",
		"fingerprint": "perf-agent", "program": "perf-agent", "kind": "script", "request_approval": true,
		"proof": k.proof("POST", registerURL, ws.credential)})
	r := c.call(t, node, "POST", "/api/v1/instances/register", map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", registerURL, ws.credential)}, string(raw))
	if r.status == http.StatusOK {
		return
	}
	id, _ := r.json()["request_id"].(string)
	r = c.admin(t, node, "POST", "/api/v1/admin/agent-approvals",
		map[string]any{"id": id, "decision": "approve", "months": 1, "create_role": true})
	if r.status != http.StatusOK {
		t.Fatalf("approve the agent on %s: %s", node, r)
	}
}

func (c cluster) allow(t *testing.T, node string) {
	t.Helper()
	r := c.admin(t, node, "POST", "/api/v1/admin/policy/settings", map[string]any{"grant_rules": map[string]any{"enforce": true,
		"rules": []map[string]any{{"agent_type": "perf-agent", "action": action, "resource": resource, "months": 1}}}})
	if r.status != http.StatusOK {
		t.Fatalf("policy settings on %s: %s", node, r)
	}
}

type grant struct {
	instance       string // the agent instance the grant belongs to
	token, session string
	key            key
}

// request registers a fresh agent instance on a node and asks it for a grant there. The reply is the
// token endpoint's: the caller decides whether a refusal is a failure.
func (c cluster) request(t *testing.T, node string, ws workstation, uses int) (grant, reply) {
	t.Helper()
	g := grant{key: newKey(t), session: unique("sess")}
	registerURL := c.issuer.String() + "/api/v1/instances/register"
	raw, _ := json.Marshal(map[string]any{"definition": "perf-agent", "public_key": g.key.std(),
		"assurance_claim": "process", "fingerprint": "perf-agent", "proof": g.key.proof("POST", registerURL, ws.credential)})
	r := c.call(t, node, "POST", "/api/v1/instances/register", map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", registerURL, ws.credential)}, string(raw))
	if r.status != http.StatusOK {
		t.Fatalf("register instance on %s: %s", node, r)
	}
	g.instance, _ = r.json()["instance_id"].(string)
	tokenURL := c.issuer.String() + "/oauth2/token"
	form := url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":         {ws.credential},
		"subject_token_type":    {"urn:ietf:params:oauth:token-type:jwt"},
		"resource":              {"urn:bap:cluster-gateway"},
		"authorization_details": {fmt.Sprintf(`[{"type":"urn:bap:operation:v1","actions":[%q],"identifier":%q,"limits":{"max_uses":%d}}]`, action, resource, uses)},
		"session_id":            {g.session},
	}
	r = c.call(t, node, "POST", "/oauth2/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded",
		"DPoP": g.key.proof("POST", tokenURL, ""), "X-BAP-Host-Proof": ws.key.proof("POST", tokenURL, ws.credential)}, form.Encode())
	g.token, _ = r.json()["access_token"].(string)
	return g, r
}

func (c cluster) issue(t *testing.T, node string, ws workstation, uses int) grant {
	t.Helper()
	g, r := c.request(t, node, ws, uses)
	if r.status != http.StatusOK || g.token == "" {
		t.Fatalf("token on %s: %s", node, r)
	}
	return g
}

// spend asks a node to use the grant once, as the gateway does. A nil error means it was allowed.
// A refusal carries the node's reason; anything else the node says is a harness failure.
func (c cluster) spend(node string, g grant) (refusal, failure error) {
	form := url.Values{"token": {g.token}, "bap_use": {"true"}, "bap_dpop": {g.key.proof("GET", useURL, g.token)},
		"bap_htm": {"GET"}, "bap_htu": {useURL}, "bap_action": {action}, "bap_resource": {resource}, "bap_session_id": {g.session}}
	r, err := c.do(node, "POST", "/oauth2/introspect", map[string]string{"Content-Type": "application/x-www-form-urlencoded",
		"X-BAP-Gateway-Token": c.gatewayToken, "Authorization": "Bearer " + c.gatewayToken}, form.Encode())
	if err != nil {
		return nil, err
	}
	active, ok := r.json()["active"].(bool)
	if r.status != http.StatusOK || !ok {
		return nil, fmt.Errorf("introspect on %s: %s", node, r)
	}
	if !active {
		return fmt.Errorf("%s refused the grant: %v", node, r.json()["bap_reason"]), nil
	}
	return nil, nil
}

func (c cluster) mustSpend(t *testing.T, node string, g grant) error {
	t.Helper()
	refusal, failure := c.spend(node, g)
	if failure != nil {
		t.Fatal(failure)
	}
	return refusal
}

// jwtClaims reads a token's payload without verifying it.
func jwtClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a compact JWT")
	}
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, json.Unmarshal(raw, &out)
}

// holds fails the test when a property a cluster must have does not hold.
func holds(t *testing.T, got error) {
	t.Helper()
	if got != nil {
		t.Fatal(got)
	}
}
