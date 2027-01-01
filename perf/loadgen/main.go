// Command loadgen measures the BAP grant workflow against a running control plane and gateway:
// register agents, have each get a single-use grant, and use it through the gateway.
// It talks to both only over HTTP, as an agent would, and writes a markdown and a JSON report.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const path = "/rpc/get_order"

var (
	// action is what the grants name. bapgateway maps the call to it (apis.json); Envoy's check
	// knows only the HTTP method, so that test passes -action GET.
	action             = "orders.read"
	cp, gw, adminToken string
	client             *http.Client
	b64                = base64.RawURLEncoding
)

type key struct {
	priv ed25519.PrivateKey
	x    string
}

func newKey() key {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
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

func send(method, u string, headers map[string]string, body string) (int, []byte, error) {
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

func admin(u string, in, out any, want int) error {
	raw, _ := json.Marshal(in)
	st, body, err := send("POST", u, map[string]string{"Content-Type": "application/json", "X-BAP-Admin-Token": adminToken}, string(raw))
	if err != nil {
		return err
	}
	if st != want {
		return fmt.Errorf("%s: HTTP %d %s", u, st, body)
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

type workstation struct {
	key        key
	credential string
}

func enroll() (workstation, error) {
	ws := workstation{key: newKey()}
	var pre map[string]any
	if err := admin(cp+"/api/v1/agents/pre-register", map[string]any{
		"app_id": "perf", "owner_email": "perf@example.test", "agent_name": "PerfAgent", "env_profile": "test",
		"permitted_scopes": []string{action, "/rpc*"}}, &pre, 201); err != nil {
		return ws, err
	}
	code, _ := pre["one_time_code"].(string)
	if code == "" {
		code, _ = pre["code"].(string)
	}
	raw, _ := json.Marshal(map[string]any{"one_time_code": code, "instance_id": "perf-workstation",
		"hostname": "perf", "binary_hash": strings.Repeat("0", 64), "public_key": ws.key.std()})
	st, body, err := send("POST", cp+"/api/v1/agents/register-edge", map[string]string{"Content-Type": "application/json"}, string(raw))
	if err != nil {
		return ws, err
	}
	var reg struct {
		Token string `json:"session_token"`
	}
	if st != 200 || json.Unmarshal(body, &reg) != nil || reg.Token == "" {
		return ws, fmt.Errorf("register-edge: HTTP %d %s", st, body)
	}
	ws.credential = reg.Token
	err = admin(cp+"/api/v1/admin/policy/settings", map[string]any{"grant_rules": map[string]any{"enforce": true,
		"rules": []map[string]any{{"agent_type": "perf-agent", "action": action, "resource": path, "months": 1}}}}, nil, 200)
	if err != nil {
		return ws, err
	}
	_, _ = ws.register(0) // refused until approved: this files the request
	return ws, approvePerfAgents()
}

// approvePerfAgents plays the admin: only an approved program gets an identity.
func approvePerfAgents() error {
	st, body, err := send("GET", cp+"/api/v1/admin/agents/overview", map[string]string{"X-BAP-Admin-Token": adminToken}, "")
	var seen struct {
		Requests []struct{ ID, Name, Status string } `json:"requests"`
	}
	if err != nil || st != 200 || json.Unmarshal(body, &seen) != nil {
		return fmt.Errorf("agent requests: HTTP %d %s %v", st, body, err)
	}
	for _, r := range seen.Requests {
		if r.Name != "perf-agent" || r.Status != "pending" {
			continue
		}
		if err := admin(cp+"/api/v1/admin/agent-approvals",
			map[string]any{"id": r.ID, "decision": "approve", "months": 1, "create_role": true}, nil, 200); err != nil {
			return err
		}
	}
	return nil
}

type agent struct {
	id  int
	key key
}

func (ws workstation) register(id int) (agent, error) {
	a := agent{id: id, key: newKey()}
	u := cp + "/api/v1/instances/register"
	raw, _ := json.Marshal(map[string]any{"definition": "perf-agent", "public_key": a.key.std(),
		"assurance_claim": "process", "proof": a.key.proof("POST", u, ws.credential),
		"fingerprint": "perf-agent", "program": "perf-agent", "kind": "script", "request_approval": true})
	st, body, err := send("POST", u, map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", u, ws.credential)}, string(raw))
	if err != nil {
		return a, err
	}
	if st != 200 {
		return a, fmt.Errorf("register: HTTP %d %s", st, trim(body))
	}
	return a, nil
}

// grantAudience is the gateway the grants are for: the one the control plane was told to name.
func grantAudience() string {
	if audience := os.Getenv("BAP_GRANT_AUDIENCE"); audience != "" {
		return audience
	}
	return "urn:bap:gateway"
}

func (ws workstation) grant(a agent, uses int) (string, error) {
	u := cp + "/oauth2/token"
	if tokenEndpoint != "" {
		u = tokenEndpoint
	}
	form := url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":         {ws.credential},
		"subject_token_type":    {"urn:ietf:params:oauth:token-type:jwt"},
		"resource":              {grantAudience()},
		"authorization_details": {fmt.Sprintf(`[{"type":"urn:bap:operation:v1","actions":[%q],"identifier":%q,"limits":{"max_uses":%d}}]`, action, path, uses)},
		"session_id":            {fmt.Sprintf("perf-%d", a.id)},
	}
	st, body, err := send("POST", u, map[string]string{"Content-Type": "application/x-www-form-urlencoded",
		"DPoP": a.key.proof("POST", u, ""), "X-BAP-Host-Proof": ws.key.proof("POST", u, ws.credential)}, form.Encode())
	if err != nil {
		return "", err
	}
	var out struct {
		Token string `json:"access_token"`
	}
	if st != 200 || json.Unmarshal(body, &out) != nil || out.Token == "" {
		return "", fmt.Errorf("grant: HTTP %d %s", st, trim(body))
	}
	return out.Token, nil
}

var tokenEndpoint string

// nodes are the control-plane nodes behind cp.
var nodes []string

func use(a agent, token, proof string) (int, []byte, error) {
	if proof == "" {
		proof = a.key.proof("GET", gw+path, token)
	}
	return send("GET", gw+path, map[string]string{"Authorization": "DPoP " + token, "DPoP": proof,
		"X-BAP-Session-ID": fmt.Sprintf("perf-%d", a.id)}, "")
}

func trim(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 220 {
		s = s[:220]
	}
	return s
}

// ---- measurement

type dist struct {
	Count int     `json:"count"`
	P50   float64 `json:"p50_ms"`
	P95   float64 `json:"p95_ms"`
	P99   float64 `json:"p99_ms"`
	Max   float64 `json:"max_ms"`
}

func summarize(d []time.Duration) dist {
	if len(d) == 0 {
		return dist{}
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	at := func(q float64) float64 { return float64(d[int(q*float64(len(d)-1))].Microseconds()) / 1000 }
	return dist{len(d), at(0.50), at(0.95), at(0.99), at(1)}
}

type stage struct {
	Label     string         `json:"label"`
	Agents    int            `json:"agents"`
	Seconds   float64        `json:"seconds"`
	OK        int            `json:"workflows_ok"`
	Failed    int            `json:"workflows_failed"`
	PerSecond float64        `json:"workflows_per_second"`
	Grant     dist           `json:"get_grant"`
	Use       dist           `json:"use_grant"`
	Total     dist           `json:"whole_workflow"`
	Errors    map[string]int `json:"errors,omitempty"`
	// Lock is what the control-plane nodes counted while holding the authority lock in this stage.
	Lock map[string]int64 `json:"authority_lock,omitempty"`
}

// runStage has every agent run workflows for d: back to back when every is zero, otherwise one
// workflow per agent per every, with the agents' starts spread evenly over that interval.
func runStage(ws workstation, agents []agent, d, every time.Duration) stage {
	label := fmt.Sprintf("%d agents, nonstop", len(agents))
	if len(agents) == 1 {
		label = "1 agent, nonstop"
	}
	if every > 0 {
		label = fmt.Sprintf("%d agents, 1 call every %s each", len(agents), every)
	}
	var (
		mu                sync.Mutex
		grants, uses, all []time.Duration
		errs              = map[string]int{}
		failed            int
		wg                sync.WaitGroup
	)
	fail := func(msg string) {
		mu.Lock()
		failed++
		if _, seen := errs[msg]; seen || len(errs) < 15 {
			errs[msg]++
		} else {
			errs["(other)"]++
		}
		mu.Unlock()
	}
	before := lockStats(nodes)
	start := time.Now()
	deadline := start.Add(d)
	for i, a := range agents {
		wg.Add(1)
		go func(i int, a agent) {
			defer wg.Done()
			next := start.Add(every * time.Duration(i) / time.Duration(len(agents)))
			for time.Now().Before(deadline) {
				if every > 0 {
					if !next.Before(deadline) {
						return
					}
					time.Sleep(time.Until(next))
					next = next.Add(every)
					if now := time.Now(); next.Before(now) {
						next = now
					}
				}
				t0 := time.Now()
				token, err := ws.grant(a, 1)
				if err != nil {
					fail(err.Error())
					time.Sleep(50 * time.Millisecond)
					continue
				}
				t1 := time.Now()
				st, body, err := use(a, token, "")
				t2 := time.Now()
				switch {
				case err != nil:
					fail("gateway: " + err.Error())
				case st != 200:
					fail(fmt.Sprintf("gateway: HTTP %d %s", st, trim(body)))
				default:
					mu.Lock()
					grants, uses, all = append(grants, t1.Sub(t0)), append(uses, t2.Sub(t1)), append(all, t2.Sub(t0))
					mu.Unlock()
				}
			}
		}(i, a)
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	return stage{label, len(agents), secs, len(all), failed, float64(len(all)) / secs, summarize(grants), summarize(uses), summarize(all), errs,
		lockDelta(before, lockStats(nodes), len(nodes))}
}

// ---- correctness, under concurrency

type check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

func checks(ws workstation, agents []agent) []check {
	n := len(agents)
	if n > 200 {
		n = 200
	}
	var once, reused, errored atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, 25)
	for _, a := range agents[:n] {
		wg.Add(1)
		sem <- struct{}{}
		go func(a agent) {
			defer func() { <-sem; wg.Done() }()
			token, err := ws.grant(a, 1)
			if err != nil {
				errored.Add(1)
				return
			}
			codes := make(chan int, 2)
			for i := 0; i < 2; i++ {
				go func() {
					st, _, err := use(a, token, "")
					if err != nil {
						st = 0
					}
					codes <- st
				}()
			}
			ok := 0
			for i := 0; i < 2; i++ {
				if <-codes == 200 {
					ok++
				}
			}
			switch ok {
			case 1:
				once.Add(1)
			case 2:
				reused.Add(1)
			default:
				errored.Add(1)
			}
		}(a)
	}
	wg.Wait()
	out := []check{{"A single-use grant sent twice at the same moment works exactly once",
		reused.Load() == 0 && once.Load() == int64(n),
		fmt.Sprintf("%d grants: %d worked once, %d worked twice, %d inconclusive", n, once.Load(), reused.Load(), errored.Load())}}

	a := agents[0]
	replay := check{Name: "A replayed proof is refused"}
	if token, err := ws.grant(a, 3); err != nil {
		replay.Detail = err.Error()
	} else {
		p := a.key.proof("GET", gw+path, token)
		first, _, _ := use(a, token, p)
		second, _, _ := use(a, token, p)
		replay.Passed = first == 200 && (second == 401 || second == 403)
		replay.Detail = fmt.Sprintf("first HTTP %d, same proof again HTTP %d", first, second)
	}
	out = append(out, replay)

	stolen := check{Name: "A grant presented with another agent's key is refused"}
	if token, err := ws.grant(a, 1); err != nil {
		stolen.Detail = err.Error()
	} else {
		st, _, _ := use(a, token, newKey().proof("GET", gw+path, token))
		stolen.Passed = st == 401 || st == 403
		stolen.Detail = fmt.Sprintf("HTTP %d", st)
	}
	out = append(out, stolen)

	st, _, _ := send("GET", gw+path, nil, "")
	return append(out, check{"A call with no grant is refused", st == 401 || st == 403, fmt.Sprintf("HTTP %d", st)})
}

// ---- real agents

// realAgents runs n agents with the bapedge binary a user installs: the identity service, and then for
// each agent `bapedge identity run`, which makes one call through `bapedge identity mcp`.
func realAgents(ws workstation, bin string, n int) check {
	out := check{Name: "Agents running the installed bapedge get a grant and read through the gateway"}
	dir, err := os.MkdirTemp("", "bap-loadtest-")
	if err != nil {
		out.Detail = err.Error()
		return out
	}
	defer os.RemoveAll(dir)
	// The workflow names a command on PATH; copying it below needs the file.
	if found, err := exec.LookPath(bin); err == nil {
		bin = found
	}
	write := func(name string, v any) string {
		p := filepath.Join(dir, name)
		raw, _ := json.Marshal(v)
		if werr := os.WriteFile(p, raw, 0o600); werr != nil && err == nil {
			err = werr
		}
		return p
	}
	write("proof_key.json", map[string]string{"kty": "OKP", "crv": "Ed25519", "x": ws.key.x,
		"d": b64.EncodeToString(ws.key.priv.Seed()), "created": "2026-01-01T00:00:00Z"})
	creds := write("credentials.json", map[string]string{"session_token": ws.credential})
	if err != nil {
		out.Detail = err.Error()
		return out
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "BAP_") {
			env = append(env, kv)
		}
	}
	env = append(env, "BAP_STATE_DIR="+dir)

	var serveLog strings.Builder
	addrFile := filepath.Join(dir, "identity.addr")
	serve := exec.Command(bin, "identity", "serve", "--controlplane", cp, "--credentials", creds,
		"--binary-hash", strings.Repeat("0", 64), "--addr-file", addrFile)
	serve.Env, serve.Stdout, serve.Stderr = env, &serveLog, &serveLog
	if err := serve.Start(); err != nil {
		out.Detail = "bapedge did not start: " + err.Error()
		return out
	}
	exited := make(chan struct{})
	go func() { _ = serve.Wait(); close(exited) }()
	defer func() { _ = serve.Process.Kill(); <-exited }()
	addr := ""
	for deadline := time.Now().Add(30 * time.Second); addr == "" && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		select {
		case <-exited:
			out.Detail = "bapedge identity serve stopped: " + trim([]byte(serveLog.String()))
			return out
		default:
		}
		if raw, err := os.ReadFile(addrFile); err == nil {
			addr = strings.TrimSpace(string(raw))
		}
	}
	if addr == "" {
		out.Detail = "bapedge identity serve did not start within 30s"
		return out
	}

	// The agent is a copy of bapedge under another name: bapedge itself can never be approved.
	agentBin := filepath.Join(dir, "perf-agent"+filepath.Ext(bin))
	code, err := os.ReadFile(bin)
	if err == nil {
		err = os.WriteFile(agentBin, code, 0o700)
	}
	if err != nil {
		out.Detail = "could not copy bapedge: " + err.Error()
		return out
	}
	launch := []string{"identity", "run", "--addr", addr, "--definition", "perf-agent", "--", agentBin, "identity", "mcp", "--gateway", gw}
	// A native program cannot ask for itself: an administrator adds it by its fingerprint.
	fingerprint := exec.Command(bin, "identity", "fingerprint", agentBin)
	fingerprint.Env = env
	printed, err := fingerprint.Output()
	_, hash, found := strings.Cut(string(printed), "fingerprint: ")
	if err == nil && !found {
		err = fmt.Errorf("no fingerprint in %q", trim(printed))
	}
	if err == nil {
		err = admin(cp+"/api/v1/admin/agent-approvals", map[string]any{"decision": "add", "name": "perf-agent",
			"program": agentBin, "fingerprint": strings.TrimSpace(hash), "months": 1, "create_role": true}, nil, 200)
	}
	if err != nil {
		out.Detail = "could not approve the agent: " + err.Error()
		return out
	}

	call := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bap_request","arguments":{"method":"GET","path":%q}}}`+"\n", path)
	var (
		mu    sync.Mutex
		ok    int
		first string
		wg    sync.WaitGroup
	)
	sem := make(chan struct{}, 5)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, launch...)
			cmd.Env, cmd.Stdin = env, strings.NewReader(call)
			cmd.WaitDelay = 5 * time.Second
			said, err := cmd.CombinedOutput()
			mu.Lock()
			defer mu.Unlock()
			if strings.Contains(string(said), "ALLOWED") {
				ok++
			} else if first == "" {
				first = fmt.Sprintf("%s %v", trim(said), err)
			}
		}()
	}
	wg.Wait()
	out.Passed = ok == n
	out.Detail = fmt.Sprintf("%d of %d agents", ok, n)
	if first != "" {
		out.Detail += "; first failure: " + strings.ReplaceAll(first, "|", "/")
	}
	return out
}

// ---- report

type report struct {
	Version      string  `json:"version"`
	Started      string  `json:"started"`
	Setup        string  `json:"setup"`
	CPUs         int     `json:"cpus"`
	Agents       int     `json:"agents"`
	Registered   dist    `json:"registration"`
	RegisterSecs float64 `json:"registration_seconds"`
	Stages       []stage `json:"stages"`
	Checks       []check `json:"checks"`

	SVID      []svidStat     `json:"jwt_svid,omitempty"`
	Endpoints []endpointStat `json:"endpoints,omitempty"`
}

func (r report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# BAP grant workflow: performance report\n\n")
	fmt.Fprintf(&b, "- Version under test: `%s`\n- Run: %s\n- Setup: %s\n- CPUs: %d, shared by everything in the test\n\n", r.Version, r.Started, r.Setup, r.CPUs)
	fmt.Fprintf(&b, "One workflow = the agent gets a single-use grant from the control plane, then calls the gateway with it. The gateway verifies it, has the control plane spend it, and reads from the backend.\n\n")
	fmt.Fprintf(&b, "## Registration\n\n%d agents registered in %.1f s (p50 %.1f ms, p99 %.1f ms).\n\n", r.Registered.Count, r.RegisterSecs, r.Registered.P50, r.Registered.P99)
	fmt.Fprintf(&b, "## Whole workflow\n\n| Stage | Workflows | Per second | p50 | p95 | p99 | max | Failed |\n|:---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, s := range r.Stages {
		fmt.Fprintf(&b, "| %s | %d | %.0f | %.1f ms | %.1f ms | %.1f ms | %.0f ms | %d |\n", s.Label, s.OK, s.PerSecond, s.Total.P50, s.Total.P95, s.Total.P99, s.Total.Max, s.Failed)
	}
	fmt.Fprintf(&b, "\n## Where the time goes\n\n| Stage | Get grant p50 | Get grant p99 | Use grant p50 | Use grant p99 |\n|:---|---:|---:|---:|---:|\n")
	for _, s := range r.Stages {
		fmt.Fprintf(&b, "| %s | %.1f ms | %.1f ms | %.1f ms | %.1f ms |\n", s.Label, s.Grant.P50, s.Grant.P99, s.Use.P50, s.Use.P99)
	}
	fmt.Fprintf(&b, "\nUnder load these times include waiting in line behind other agents.\n")
	b.WriteString(lockTable(r.Stages))
	fmt.Fprintf(&b, "\n## Checks\n\n| Check | Result | Detail |\n|---|---|---|\n")
	for _, c := range r.Checks {
		res := "pass"
		if !c.Passed {
			res = "FAIL"
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Name, res, c.Detail)
	}
	for _, s := range r.Stages {
		if len(s.Errors) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## Errors: %s\n\n", s.Label)
		for msg, n := range s.Errors {
			fmt.Fprintf(&b, "- %d x `%s`\n", n, strings.ReplaceAll(msg, "`", "'"))
		}
	}
	b.WriteString(svidMarkdown(r.SVID))
	b.WriteString(endpointMarkdown(r.Endpoints))
	return b.String()
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "loadgen: "+format+"\n", args...)
	os.Exit(2)
}

func waitHealthy(u string) {
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if st, _, err := send("GET", u, nil, ""); err == nil && st == 200 {
			return
		}
	}
	die("%s did not become healthy", u)
}

func main() {
	n := flag.Int("agents", 1000, "number of agents")
	d := flag.Duration("duration", 60*time.Second, "how long each load stage runs")
	outDir := flag.String("out", "results", "folder for report.md and report.json")
	setup := flag.String("setup", "local processes", "one line describing where this ran")
	version := flag.String("version", "local build", "published version under test")
	bapedge := flag.String("bapedge", "", "bapedge binary to also run real agents with")
	realN := flag.Int("real-agents", 25, "how many real agents to run when -bapedge is set")
	fake := flag.String("fake-backend", "", "serve a stub backend on this address (local smoke runs)")
	paces := flag.String("paces", "10s,1s", "paced stages to run with all agents: one workflow per agent per interval")
	flag.StringVar(&cp, "cp", "http://127.0.0.1:8080", "control plane URL")
	flag.StringVar(&gw, "gateway", "http://127.0.0.1:8081", "gateway URL")
	flag.StringVar(&action, "action", action, "action the grants name")
	nodeList := flag.String("nodes", "", "control-plane nodes to read lock figures from, comma separated (default: -cp)")
	skipNew := flag.Bool("skip-new-endpoints", false, "do not test the SVID, check-in and public key endpoints (for a version that predates them)")
	svidCap := flag.Int("svid-workers", 50, "most workers per algorithm or endpoint in the identity and check-in load")
	endpointSecs := flag.Duration("endpoint-seconds", 20*time.Second, "how long each identity and check-in load runs, per algorithm or endpoint")
	flag.Parse()
	if *n < 1 {
		die("-agents must be at least 1")
	}
	var intervals []time.Duration
	for _, p := range strings.Split(*paces, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		every, err := time.ParseDuration(p)
		if err != nil || every <= 0 {
			die("-paces: %q is not an interval such as 1s", p)
		}
		intervals = append(intervals, every)
	}
	adminToken = os.Getenv("BAP_ADMIN_TOKEN")
	if nodes = strings.Split(*nodeList, ","); *nodeList == "" {
		nodes = []string{cp}
	}
	client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		MaxIdleConns: 2*(*n) + 100, MaxIdleConnsPerHost: *n + 50, IdleConnTimeout: 90 * time.Second}}
	if *fake != "" {
		ln, err := net.Listen("tcp", *fake)
		if err != nil {
			die("%v", err)
		}
		go func() {
			_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { backendHits.Add(1); _, _ = w.Write([]byte(`{"id":1}`)) }))
		}()
	}

	waitHealthy(cp + "/health")
	waitHealthy(gw + "/health")
	if st, body, err := send("GET", cp+"/.well-known/oauth-authorization-server", nil, ""); err == nil && st == 200 {
		var meta struct {
			Token string `json:"token_endpoint"`
		}
		if json.Unmarshal(body, &meta) == nil {
			tokenEndpoint = meta.Token
		}
	}
	ws, err := enroll()
	if err != nil {
		die("enroll: %v", err)
	}

	fmt.Printf("registering %d agents...\n", *n)
	agents := make([]agent, *n)
	times := make([]time.Duration, *n)
	var wg sync.WaitGroup
	var regErr atomic.Value
	sem := make(chan struct{}, 50)
	regStart := time.Now()
	for i := range agents {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer func() { <-sem; wg.Done() }()
			t0 := time.Now()
			a, err := ws.register(i)
			if err != nil {
				regErr.Store(err.Error())
				return
			}
			agents[i], times[i] = a, time.Since(t0)
		}(i)
	}
	wg.Wait()
	if msg := regErr.Load(); msg != nil {
		die("an agent could not register: %v", msg)
	}
	regSecs := time.Since(regStart).Seconds()

	// The backend may still be starting. Nothing is measured until one workflow has worked.
	var last string
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		token, err := ws.grant(agents[0], 1)
		if err != nil {
			last = err.Error()
		} else if st, body, err := use(agents[0], token, ""); err == nil && st == 200 {
			break
		} else {
			last = fmt.Sprintf("gateway: HTTP %d %s %v", st, trim(body), err)
		}
		if time.Now().After(deadline) {
			die("not one workflow succeeded: %s", last)
		}
	}

	r := report{Version: *version, Started: time.Now().UTC().Format(time.RFC3339), Setup: *setup, CPUs: runtime.NumCPU(),
		Agents: *n, Registered: summarize(times), RegisterSecs: regSecs}
	r.Checks = checks(ws, agents)
	r.Checks = append(r.Checks, effectChecks(ws, agents[0], *fake != "")...)
	if *skipNew {
		r.Checks = append(r.Checks, check{"SVID, check-in and public key endpoints", true, "skipped on request: the version under test predates them"})
	} else {
		r.Checks = append(r.Checks, svidChecks(ws)...)
		r.Checks = append(r.Checks, syncChecks(ws)...)
	}
	if *bapedge != "" && *realN > 0 {
		fmt.Printf("running %d agents with %s...\n", *realN, *bapedge)
		r.Checks = append(r.Checks, realAgents(ws, *bapedge, *realN))
	}
	levels := []int{1}
	if *n > 100 {
		levels = append(levels, 100)
	}
	if *n > 1 {
		levels = append(levels, *n)
	}
	for _, every := range intervals {
		fmt.Printf("running %d agent(s), one call every %s each, for %s...\n", *n, every, *d)
		r.Stages = append(r.Stages, runStage(ws, agents, *d, every))
	}
	for _, level := range levels {
		fmt.Printf("running %d agent(s) nonstop for %s...\n", level, *d)
		r.Stages = append(r.Stages, runStage(ws, agents[:level], *d, 0))
	}
	svidDur := *endpointSecs
	if svidDur > 5*time.Minute {
		svidDur = 5 * time.Minute
	}
	svidWorkers := *n
	if svidWorkers > *svidCap {
		svidWorkers = *svidCap
	}
	fmt.Printf("running JWT-SVID issuing with %d workers, %s per algorithm...\n", svidWorkers, svidDur)
	if !*skipNew {
		r.SVID = svidLoad(ws, svidWorkers, svidDur)
		r.Endpoints = endpointLoad(ws, svidWorkers, svidDur)
	}
	svidFailed, svidIssued := 0, 0
	for _, s := range r.SVID {
		svidFailed += s.Failed
		svidIssued += s.OK
	}
	r.Checks = append(r.Checks, check{"JWT-SVIDs are issued and verified under load without failures", *skipNew || (len(r.SVID) >= 2 && svidFailed == 0 && svidIssued > 0),
		fmt.Sprintf("%d issued across %d algorithms, %d failed", svidIssued, len(r.SVID), svidFailed)})
	epFailed, epOK := 0, 0
	for _, s := range r.Endpoints {
		epFailed += s.Failed
		epOK += s.OK
	}
	r.Checks = append(r.Checks, check{"Check-in and public key endpoints answer under load without failures", *skipNew || (len(r.Endpoints) == 3 && epFailed == 0 && epOK > 0),
		fmt.Sprintf("%d calls across %d endpoints, %d failed", epOK, len(r.Endpoints), epFailed)})
	failed, total := 0, 0
	for _, s := range r.Stages {
		failed += s.Failed
		total += s.Failed + s.OK
	}
	r.Checks = append(r.Checks, check{"No workflow fails under load", failed == 0 && total > 0,
		fmt.Sprintf("%d failed out of %d attempts", failed, total)})

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		die("%v", err)
	}
	raw, _ := json.MarshalIndent(r, "", "  ")
	md := r.markdown()
	if err := os.WriteFile(filepath.Join(*outDir, "report.json"), raw, 0o644); err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "report.md"), []byte(md), 0o644); err != nil {
		die("%v", err)
	}
	fmt.Println(md)
	for _, c := range r.Checks {
		if !c.Passed {
			os.Exit(1)
		}
	}
}
