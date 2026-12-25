package cluster

// What several control-plane nodes must do to behave as one. Device login and write approvals across
// nodes are not here yet: both need an identity provider.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- Holds today. A failure here means the harness or the control plane is broken.

func TestLoadBalancerReachesEveryNode(t *testing.T) {
	c := connect(t)
	seen := map[string]bool{}
	for range 4 * len(c.nodes) {
		r := c.call(t, c.lb, "GET", "/health", nil, "")
		if r.status != http.StatusOK {
			t.Fatalf("health through the load balancer: %s", r)
		}
		seen[r.header.Get("X-Upstream")] = true
	}
	if len(seen) != len(c.nodes) {
		t.Fatalf("reached %d of %d nodes: %v", len(seen), len(c.nodes), seen)
	}
}

func TestSingleUseGrantSpentInParallelOnOneNode(t *testing.T) {
	c := connect(t)
	node := c.nodes[0]
	g := c.issue(t, node, c.enroll(t, node), 1)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			refusal, failure := c.spend(node, g)
			switch {
			case failure != nil:
				t.Error(failure)
			case refusal == nil:
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if got := allowed.Load(); got != 1 {
		t.Fatalf("a single-use grant was allowed %d times", got)
	}
}

func TestGrantCannotBeSpentTwiceOnOneNode(t *testing.T) {
	c := connect(t)
	node := c.nodes[0]
	g := c.issue(t, node, c.enroll(t, node), 1)
	if err := c.mustSpend(t, node, g); err != nil {
		t.Fatal(err)
	}
	if c.mustSpend(t, node, g) == nil {
		t.Fatal("a spent single-use grant was allowed again")
	}
}

// --- Shared state.

// prepare gives both nodes the same rules, so that only missing shared state can refuse a grant.
func prepare(t *testing.T) (c cluster, a, b string, ws workstation) {
	t.Helper()
	c = connect(t)
	a, b = c.nodes[0], c.nodes[1]
	ws = c.enroll(t, a)
	c.allow(t, b)
	return c, a, b, ws
}

func TestGrantIssuedOnOneNodeWorksOnAnother(t *testing.T) {
	c, a, b, ws := prepare(t)
	holds(t, c.mustSpend(t, b, c.issue(t, a, ws, 1)))
}

func TestUseBudgetIsSharedAcrossNodes(t *testing.T) {
	c, a, b, ws := prepare(t)
	g := c.issue(t, a, ws, 2)
	check := func() error {
		if err := c.mustSpend(t, a, g); err != nil {
			t.Fatal(err)
		}
		if err := c.mustSpend(t, b, g); err != nil {
			return err
		}
		for _, node := range []string{a, b} {
			if c.mustSpend(t, node, g) == nil {
				return fmt.Errorf("%s allowed a third use of a two-use grant", node)
			}
		}
		return nil
	}
	holds(t, check())
}

func TestRevocationOnOneNodeIsRefusedOnAnother(t *testing.T) {
	c, a, b, ws := prepare(t)
	g := c.issue(t, a, ws, 3)
	check := func() error {
		if err := c.mustSpend(t, b, g); err != nil {
			return err
		}
		claims, err := jwtClaims(g.token)
		if err != nil {
			t.Fatal(err)
		}
		grantID, _ := claims["jti"].(string)
		if r := c.admin(t, a, "POST", "/api/v1/grants/revoke", map[string]any{"grant_id": grantID}); r.status != http.StatusOK || grantID == "" {
			t.Fatalf("revoke %q: %s", grantID, r)
		}
		if c.mustSpend(t, b, g) == nil {
			return errors.New("a revoked grant was still allowed")
		}
		return nil
	}
	holds(t, check())
}

func TestEnrolmentCodeFromOneNodeIsRedeemedOnAnother(t *testing.T) {
	c := connect(t)
	r := c.redeem(t, c.nodes[1], c.preRegister(t, c.nodes[0]), newKey(t))
	var got error
	if r.status != http.StatusOK {
		got = fmt.Errorf("redeem on the second node: %s", r)
	}
	holds(t, got)
}

func TestUserRevocationIsSeenByAnotherNode(t *testing.T) {
	c := connect(t)
	user := unique("cluster-user")
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/control/agent/revoke",
		map[string]any{"target": user, "user_id": user, "action": "revoke"}); r.status != http.StatusOK {
		t.Fatalf("revoke user: %s", r)
	}
	listed := func(node string) bool {
		r := c.admin(t, node, "GET", "/api/v1/control/revocations", nil)
		if r.status != http.StatusOK {
			t.Fatalf("revocations on %s: %s", node, r)
		}
		return strings.Contains(string(r.body), user)
	}
	if !listed(c.nodes[0]) {
		t.Fatal("the node that revoked the user does not list it")
	}
	var got error
	if !listed(c.nodes[1]) {
		got = errors.New("revoked user is not listed by the second node")
	}
	holds(t, got)
}

func TestAuditEventSentToTwoNodesIsCountedOnce(t *testing.T) {
	c := connect(t)
	event := []map[string]any{{"event_id": unique("cluster-event"), "source": "cluster-test", "full_command": "cluster test", "decision": "allow"}}
	ingested := func(node string) float64 {
		r := c.admin(t, node, "POST", "/api/v1/audit/ingest", event)
		n, ok := r.json()["ingested"].(float64)
		if r.status != http.StatusOK || !ok {
			t.Fatalf("ingest on %s: %s", node, r)
		}
		return n
	}
	if n := ingested(c.nodes[0]); n != 1 {
		t.Fatalf("first copy: ingested %v", n)
	}
	// The control: one node does recognise the copy.
	if n := ingested(c.nodes[0]); n != 0 {
		t.Fatalf("second copy to the same node: ingested %v", n)
	}
	var got error
	if n := ingested(c.nodes[1]); n != 0 {
		got = fmt.Errorf("the same event was counted twice (second node ingested %v)", n)
	}
	holds(t, got)
}

func TestEveryNodeReportsOneServerEpoch(t *testing.T) {
	c := connect(t)
	epochs := map[string]bool{}
	for _, node := range c.nodes {
		epoch := c.call(t, node, "GET", "/health", nil, "").header.Get("X-BAP-Server-Epoch")
		if epoch == "" {
			t.Fatalf("%s sent no server epoch", node)
		}
		epochs[epoch] = true
	}
	var got error
	if len(epochs) != 1 {
		got = fmt.Errorf("nodes report %d different server epochs, so an edge would replay its archive on each change", len(epochs))
	}
	holds(t, got)
}

func TestEscalationRaisedOnOneNodeIsResolvedOnAnother(t *testing.T) {
	c := connect(t)
	r := c.admin(t, c.nodes[0], "POST", "/api/v1/escalation/request", map[string]any{"task_id": unique("task"),
		"session_id": unique("sess"), "agent_id": "perf-agent", "resource": resource, "action": action, "reason": "cluster test"})
	id, _ := r.json()["escalation_id"].(string)
	if id == "" {
		t.Fatalf("request: %s", r)
	}
	if r := c.admin(t, c.nodes[1], "POST", "/api/v1/escalation/resolve", map[string]any{"escalation_id": id,
		"decision": "approve", "reviewer_email": "reviewer@example.test"}); r.status != http.StatusOK {
		t.Fatalf("resolve on the second node: %s", r)
	}
	r = c.admin(t, c.nodes[2], "GET", "/api/v1/escalation/"+id, nil)
	if signed, _ := r.json()["ephemeral_grant"].(string); r.status != http.StatusOK || signed == "" {
		t.Fatalf("read on the third node: %s", r)
	}
}

func TestIntentAttestedOnOneNodeIsVerifiedOnAnother(t *testing.T) {
	c := connect(t)
	task, sess := unique("task"), unique("sess")
	// An attestation is bound to a session that exists.
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/sessions/start", map[string]any{"session_id": sess, "app_id": "claude-code", "instance_id": "perf"}); r.status >= 300 {
		t.Fatalf("start session: %s", r)
	}
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/intent/attest", map[string]any{"task_id": task,
		"session_id": sess, "goal_description": "cluster test", "permitted_envs": []string{"staging"}}); r.status >= 300 {
		t.Fatalf("attest: %s", r)
	}
	r := c.admin(t, c.nodes[1], "POST", "/api/v1/intent/verify", map[string]any{"task_id": task, "attempted_action": "read", "target_env": "staging"})
	if allowed, _ := r.json()["allowed"].(bool); !allowed {
		t.Fatalf("verify on the second node: %s", r)
	}
}

// A device sign-in takes three requests, and a load balancer may send each to a different node.
func TestDeviceSignInSpansNodes(t *testing.T) {
	c := connect(t)
	post := map[string]string{"Content-Type": "application/json"}
	started := c.call(t, c.nodes[0], "POST", "/api/v1/auth/oidc/device-code", post, `{"client_id":"cluster-test","app_id":"developer"}`)
	deviceCode, _ := started.json()["device_code"].(string)
	userCode, _ := started.json()["user_code"].(string)
	if deviceCode == "" || userCode == "" {
		t.Fatalf("device code: %s", started)
	}
	approved := c.admin(t, c.nodes[1], "POST", "/api/v1/auth/oidc/device-verify",
		map[string]string{"user_code": userCode, "user_email": "dev@example.com"})
	if approved.status != http.StatusOK {
		t.Fatalf("approve on the second node: %s", approved)
	}
	last := c.nodes[len(c.nodes)-1]
	collected := c.call(t, last, "POST", "/api/v1/auth/oidc/device-token", post, `{"device_code":"`+deviceCode+`"}`)
	if token, _ := collected.json()["session_token"].(string); collected.status != http.StatusOK || token == "" {
		t.Fatalf("collect on the last node: %s", collected)
	}
}

// A dashboard gets its stream ticket from whichever node the load balancer picks, and opens the
// stream on another. It works once, anywhere.
func TestStreamTicketFromOneNodeWorksOnceOnAnother(t *testing.T) {
	c := connect(t)
	issued := c.admin(t, c.nodes[0], "POST", "/api/v1/auth/stream-ticket", nil)
	ticket, _ := issued.json()["ticket"].(string)
	if ticket == "" {
		t.Fatalf("no ticket: %s", issued)
	}
	open := func(node string) int {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, node+"/api/v1/activity/stream?ticket="+url.QueryEscape(ticket), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = c.issuer.Host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("stream on %s: %v", node, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := open(c.nodes[1]); code != http.StatusOK {
		t.Fatalf("another node refused a new ticket: %d", code)
	}
	if code := open(c.nodes[2]); code == http.StatusOK {
		t.Fatal("a used ticket opened a second stream")
	}
}

func TestSaaSBindingAndStepUpHoldAcrossNodes(t *testing.T) {
	c := connect(t)
	session := unique("sess-saas")
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/sessions/start", map[string]any{"session_id": session, "app_id": "antigravity"}); r.status >= 300 {
		t.Fatalf("session: %s", r)
	}
	exchanged := c.admin(t, c.nodes[0], "POST", "/api/v1/sts/token", map[string]any{"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token": session, "audience": "github", "scope": "repo:read", "max_uses": 1})
	token, _ := exchanged.json()["access_token"].(string)
	if token == "" {
		t.Fatalf("no token: %s", exchanged)
	}
	body := `{"token_id":"` + token + `","caller_session_id":"` + session + `"}`
	var used atomic.Int32
	var wait sync.WaitGroup
	for i := range 8 {
		wait.Go(func() {
			r, err := c.do(c.nodes[i%len(c.nodes)], "POST", "/api/v1/saas/tokens/verify", map[string]string{"Content-Type": "application/json", "X-BAP-Admin-Token": c.adminToken}, body)
			if err == nil && r.status == http.StatusOK {
				used.Add(1)
			}
		})
	}
	wait.Wait()
	if used.Load() != 1 {
		t.Fatalf("a binding with a use limit of 1 was used %d times", used.Load())
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	asked := c.admin(t, c.nodes[0], "POST", "/api/v1/endpoint/stepup/challenge", map[string]any{"agent_id": unique("agent"), "operation": "deploy", "public_key": hex.EncodeToString(pub)})
	id, _ := asked.json()["challenge_id"].(string)
	nonce, _ := asked.json()["nonce"].(string)
	answer := map[string]any{"challenge_id": id, "method": "WINDOWS_HELLO",
		"biometric_signature": hex.EncodeToString(ed25519.Sign(priv, []byte(id+":"+nonce+":WINDOWS_HELLO")))}
	if r := c.admin(t, c.nodes[1], "POST", "/api/v1/endpoint/stepup/verify", answer); r.status != http.StatusOK {
		t.Fatalf("another node refused the challenge: %s", r)
	}
	if r := c.admin(t, c.nodes[2], "POST", "/api/v1/endpoint/stepup/verify", answer); r.status == http.StatusOK {
		t.Fatal("a used challenge was accepted by a third node")
	}
}

func TestActivityOnOneNodeIsListedByAnother(t *testing.T) {
	c := connect(t)
	session := unique("activity")
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/activity/ingest", map[string]any{"session_id": session, "agent_id": "a", "action": "repo:read"}); r.status >= 300 {
		t.Fatalf("ingest: %s", r)
	}
	for _, node := range c.nodes[1:] {
		var listed reply
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(string(listed.body), session); time.Sleep(500 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s does not list it: %s", node, listed)
			}
			listed = c.admin(t, node, "GET", "/api/v1/activity/live?limit=200", nil)
		}
	}
}
