package cluster

// The promises that must survive any change to how nodes share state. Each test makes all nodes act
// at once, so an ordering or stale-memory mistake shows up as a grant allowed once too often.

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every attempt on every grant is made at the same time, spread over the nodes. Each grant must be
// allowed exactly as often as its budget says: no more, and no less.
func TestMixedSpendingAcrossNodesMatchesEveryBudget(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	for round := range 3 {
		grants := make([]grant, 30)
		uses, attempts := make([]int, len(grants)), make([]int, len(grants))
		var order []int
		for i := range grants {
			uses[i] = 1 + rand.IntN(4)
			attempts[i] = 1 + rand.IntN(9)
			grants[i] = c.issue(t, c.nodes[rand.IntN(len(c.nodes))], ws, uses[i])
			for range attempts[i] {
				order = append(order, i)
			}
		}
		rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		allowed := make([]atomic.Int64, len(grants))
		var wg sync.WaitGroup
		for _, i := range order {
			node := c.nodes[rand.IntN(len(c.nodes))]
			wg.Go(func() {
				refusal, failure := c.spend(node, grants[i])
				switch {
				case failure != nil:
					t.Error(failure)
				case refusal == nil:
					allowed[i].Add(1)
				}
			})
		}
		wg.Wait()
		for i := range grants {
			if got, want := int(allowed[i].Load()), min(uses[i], attempts[i]); got != want {
				t.Errorf("round %d, grant %d: %d attempts on a %d-use grant were allowed %d times", round, i, attempts[i], uses[i], got)
			}
		}
	}
}

// Once the revoke is answered, no spend that starts afterwards may be allowed on any node.
func TestRevokeIsFinalWhileEveryNodeIsSpending(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	for range 3 {
		g := c.issue(t, c.nodes[0], ws, 100000)
		claims, err := jwtClaims(g.token)
		if err != nil {
			t.Fatal(err)
		}
		var revoked, stop atomic.Bool
		var before atomic.Int64
		var wg sync.WaitGroup
		for _, node := range c.nodes {
			for range 3 {
				wg.Go(func() {
					for !stop.Load() {
						late := revoked.Load()
						refusal, failure := c.spend(node, g)
						if failure != nil {
							t.Error(failure)
							return
						}
						if refusal == nil {
							if late {
								t.Errorf("%s allowed a grant after its revocation was answered", node)
								return
							}
							before.Add(1)
						}
					}
				})
			}
		}
		time.Sleep(500 * time.Millisecond)
		r := c.admin(t, c.nodes[1], "POST", "/api/v1/grants/revoke", map[string]any{"grant_id": claims["jti"]})
		revoked.Store(true)
		time.Sleep(500 * time.Millisecond)
		stop.Store(true)
		wg.Wait()
		if r.status != http.StatusOK || before.Load() == 0 {
			t.Fatalf("revoke: %s; spends allowed before it: %d", r, before.Load())
		}
	}
}

// statusEntry returns where a grant sits in the status list.
func statusEntry(t *testing.T, token string) (int, string) {
	t.Helper()
	claims, err := jwtClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	status, _ := claims["status"].(map[string]any)
	list, _ := status["status_list"].(map[string]any)
	idx, ok := list["idx"].(float64)
	uri, _ := list["uri"].(string)
	if !ok || uri == "" {
		t.Fatalf("grant has no status list entry: %v", claims["status"])
	}
	return int(idx), uri
}

// Gateways refuse a grant by its place in the status list, so no two grants may share one, and every
// node's list must cover the places the other nodes gave out.
func TestStatusListEntriesAreUniqueAndEveryNodeShowsARevocation(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	seen := map[int]bool{}
	var last grant
	for range 40 {
		for _, node := range c.nodes {
			last = c.issue(t, node, ws, 1)
			idx, _ := statusEntry(t, last.token)
			if seen[idx] {
				t.Fatalf("status list entry %d was given to two grants", idx)
			}
			seen[idx] = true
		}
	}
	claims, err := jwtClaims(last.token)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/grants/revoke", map[string]any{"grant_id": claims["jti"]}); r.status != http.StatusOK {
		t.Fatalf("revoke: %s", r)
	}
	idx, uri := statusEntry(t, last.token)
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range c.nodes {
		r := c.call(t, node, "GET", u.Path, nil, "")
		if r.status != http.StatusOK {
			t.Fatalf("status list on %s: %s", node, r)
		}
		published, err := jwtClaims(string(r.body))
		if err != nil {
			t.Fatal(err)
		}
		list, _ := published["status_list"].(map[string]any)
		encoded, _ := list["lst"].(string)
		packed, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := zlib.NewReader(bytes.NewReader(packed))
		if err != nil {
			t.Fatal(err)
		}
		bits, err := io.ReadAll(zr)
		if err != nil || idx/8 >= len(bits) || bits[idx/8]&(1<<(idx%8)) == 0 {
			t.Errorf("%s does not list entry %d as revoked (%d entries, %v)", node, idx, len(bits)*8, err)
		}
	}
}

// Spending changes little, so a node may take a short cut to catch up. A change of rules made on one
// node must still be in force on the others at their next request.
func TestARuleChangeOnOneNodeIsEnforcedByBusyNodes(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	g := c.issue(t, c.nodes[1], ws, 1000)
	for range 5 {
		for _, node := range c.nodes {
			c.issue(t, node, ws, 1)
			if err := c.mustSpend(t, node, g); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() { c.allow(t, c.nodes[0]) })
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/admin/policy/settings",
		map[string]any{"grant_rules": map[string]any{"enforce": true, "rules": []map[string]string{}}}); r.status != http.StatusOK {
		t.Fatalf("remove the rules: %s", r)
	}
	for _, node := range c.nodes {
		if _, r := c.request(t, node, ws, 1); r.status != http.StatusForbidden {
			t.Errorf("%s did not refuse a grant that no rule allows: %s", node, r)
		}
		// The grant was issued by another node than the one that took the rule away.
		if c.mustSpend(t, node, g) == nil {
			t.Errorf("%s allowed a grant issued before its rule was removed", node)
		}
	}
}

// spawn starts a subagent of the parent's agent on one node and delegates the parent's grant to it on
// another.
func (c cluster) spawn(t *testing.T, registerOn, delegateOn string, ws workstation, parent grant) grant {
	t.Helper()
	child := grant{key: newKey(t), session: unique("sess")}
	registerURL := c.issuer.String() + "/api/v1/instances/register"
	raw, _ := json.Marshal(map[string]any{"definition": "perf-agent", "public_key": child.key.std(), "assurance_claim": "process",
		"proof": child.key.proof("POST", registerURL, ws.credential), "parent_instance": parent.instance,
		"parent_proof": parent.key.proof("POST", registerURL, ws.credential)})
	r := c.call(t, registerOn, "POST", "/api/v1/instances/register", map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", registerURL, ws.credential)}, string(raw))
	child.instance, _ = r.json()["instance_id"].(string)
	if r.status != http.StatusOK || child.instance == "" {
		t.Fatalf("register subagent on %s: %s", registerOn, r)
	}
	delegateURL := c.issuer.String() + "/api/v1/grants/delegate"
	raw, _ = json.Marshal(map[string]any{"parent_token": parent.token, "child_agent_id": unique("sub"), "session_id": child.session,
		"child_instance": child.instance, "child_public_key": child.key.std(),
		"child_proof": child.key.proof("POST", delegateURL, parent.token)})
	r = c.call(t, delegateOn, "POST", "/api/v1/grants/delegate",
		map[string]string{"Content-Type": "application/json", "DPoP": parent.key.proof("POST", delegateURL, parent.token)}, string(raw))
	child.token, _ = r.json()["token"].(string)
	if r.status != http.StatusOK || child.token == "" {
		t.Fatalf("delegate on %s: %s", delegateOn, r)
	}
	return child
}

// Two subagents on different nodes draw on one budget: the parent's.
func TestChildrenOnDifferentNodesShareTheParentsBudget(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	for range 3 {
		parent := c.issue(t, c.nodes[0], ws, 3)
		holders := []grant{parent, c.spawn(t, c.nodes[1], c.nodes[2], ws, parent), c.spawn(t, c.nodes[2], c.nodes[0], ws, parent)}
		var allowed atomic.Int64
		var wg sync.WaitGroup
		for i := range 18 {
			wg.Go(func() {
				refusal, failure := c.spend(c.nodes[i%len(c.nodes)], holders[i/len(c.nodes)%len(holders)])
				switch {
				case failure != nil:
					t.Error(failure)
				case refusal == nil:
					allowed.Add(1)
				}
			})
		}
		wg.Wait()
		if got := allowed.Load(); got != 3 {
			t.Errorf("a parent with three uses and its two subagents were allowed %d times", got)
		}
	}
}

// After all nodes have written at once, each must still see one unbroken audit chain.
func TestAuditChainStaysWholeAcrossNodes(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	g := c.issue(t, c.nodes[0], ws, 1000)
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			if _, failure := c.spend(c.nodes[i%len(c.nodes)], g); failure != nil {
				t.Error(failure)
			}
		})
	}
	wg.Wait()
	for _, node := range c.nodes {
		r := c.admin(t, node, "POST", "/api/v1/audit/ingest", []map[string]any{{"event_id": unique("chain"),
			"source": "cluster-test", "full_command": "chain check", "decision": "allow"}})
		if valid, _ := r.json()["chain_valid"].(bool); r.status != http.StatusOK || !valid {
			t.Errorf("%s: %s", node, r)
		}
	}
}

// The load report explains slowness with these figures, so they must count what happened.
func TestLockFiguresCountWhatANodeServed(t *testing.T) {
	c := connect(t)
	node := c.nodes[0]
	read := func() map[string]any {
		r := c.admin(t, node, "GET", "/api/v1/admin/authority/stats", nil)
		if r.status != http.StatusOK {
			t.Fatalf("stats: %s", r)
		}
		return r.json()
	}
	before := read()
	c.allow(t, node)
	after := read()
	for _, name := range []string{"batches", "requests"} {
		was, _ := before[name].(float64)
		is, _ := after[name].(float64)
		// At least one: the gateway may be asking this node something of its own meanwhile.
		if is < was+1 {
			t.Errorf("%s went from %v to %v after one request", name, was, is)
		}
	}
}

// Nodes read each other's agent instances row by row. A node that already holds an instance must take
// over a later change to it.
func TestAnInstanceRevokedOnOneNodeIsRefusedByNodesThatKnewIt(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	parent := c.issue(t, c.nodes[0], ws, 100)
	for _, node := range c.nodes[1:] {
		c.spawn(t, node, node, ws, parent) // the node now holds the parent
	}
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/instances/revoke", map[string]any{"instance_id": parent.instance}); r.status != http.StatusOK {
		t.Fatalf("revoke instance: %s", r)
	}
	registerURL := c.issuer.String() + "/api/v1/instances/register"
	for _, node := range c.nodes {
		if c.mustSpend(t, node, parent) == nil {
			t.Errorf("%s allowed the grant of a revoked instance", node)
		}
		k := newKey(t)
		raw, _ := json.Marshal(map[string]any{"definition": "perf-agent", "public_key": k.std(), "assurance_claim": "process",
			"proof": k.proof("POST", registerURL, ws.credential), "parent_instance": parent.instance,
			"parent_proof": parent.key.proof("POST", registerURL, ws.credential)})
		r := c.call(t, node, "POST", "/api/v1/instances/register", map[string]string{"Content-Type": "application/json",
			"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", registerURL, ws.credential)}, string(raw))
		if r.status == http.StatusOK || r.status >= http.StatusInternalServerError {
			t.Errorf("%s did not refuse a subagent of a revoked instance: %s", node, r)
		}
	}
}

// Check-in state is read row by row as well.
func TestASweepDemandedOnOneNodeReachesACheckInOnAnother(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	signed := func(node, path string, body map[string]any) reply {
		u := c.issuer.String() + path
		raw, _ := json.Marshal(body)
		return c.call(t, node, "POST", path, map[string]string{"Content-Type": "application/json",
			"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", u, ws.credential)}, string(raw))
	}
	checkIn := func(node string) (action, demand string) {
		r := signed(node, "/api/v1/audit/sync/hello", map[string]any{"unsent": 0, "version": "cluster"})
		if r.status != http.StatusOK {
			t.Fatalf("check in on %s: %s", node, r)
		}
		action, _ = r.json()["action"].(string)
		demand, _ = r.json()["demand_id"].(string)
		return action, demand
	}
	// Both nodes know the workstation, and any sweep it already owed is done.
	for _, node := range c.nodes[:2] {
		if action, demand := checkIn(node); action == "sweep" {
			if r := signed(node, "/api/v1/audit/sync/result", map[string]any{"demand_id": demand, "sent": 0, "remaining": 0}); r.status != http.StatusOK {
				t.Fatalf("report on %s: %s", node, r)
			}
		}
	}
	if action, _ := checkIn(c.nodes[1]); action == "sweep" {
		t.Fatal("a sweep is still owed before one was demanded")
	}
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/admin/sync/request", map[string]any{"all": true}); r.status != http.StatusAccepted {
		t.Fatalf("demand a sweep: %s", r)
	}
	if action, _ := checkIn(c.nodes[1]); action != "sweep" {
		t.Fatalf("the second node answered the check-in with %q, not the sweep demanded on the first", action)
	}
}

// A grant may be issued by another node than the one that later revokes its instance.
func TestRevokingAnInstanceRevokesGrantsIssuedByOtherNodes(t *testing.T) {
	c := connect(t)
	ws := c.enroll(t, c.nodes[0])
	parent := c.issue(t, c.nodes[0], ws, 100)
	child := c.spawn(t, c.nodes[1], c.nodes[1], ws, parent) // the second node issues the child's grant
	if err := c.mustSpend(t, c.nodes[2], child); err != nil {
		t.Fatal(err)
	}
	if r := c.admin(t, c.nodes[2], "POST", "/api/v1/instances/revoke", map[string]any{"instance_id": child.instance}); r.status != http.StatusOK {
		t.Fatalf("revoke instance: %s", r)
	}
	for _, node := range c.nodes {
		if c.mustSpend(t, node, child) == nil {
			t.Errorf("%s allowed the grant of a revoked instance", node)
		}
	}
}

// A single-use token offered to every node is accepted by one of them.
func TestASingleUseTokenIsUsedOnceAcrossNodes(t *testing.T) {
	c := connect(t)
	sess := unique("sess")
	if r := c.admin(t, c.nodes[0], "POST", "/api/v1/sessions/start", map[string]any{"session_id": sess, "app_id": "claude-code", "instance_id": "perf"}); r.status >= 300 {
		t.Fatalf("start a session: %s", r)
	}
	exchange := map[string]any{"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": "grant-" + unique("single"),
		"session_id": sess, "audience": "github", "scope": "repo:read"}
	accepted := 0
	for _, node := range c.nodes {
		if r := c.admin(t, node, "POST", "/api/v1/sts/token", exchange); r.status == http.StatusOK {
			accepted++
		} else if r.status != http.StatusUnauthorized {
			t.Fatalf("%s: %s", node, r)
		}
	}
	if accepted != 1 {
		t.Fatalf("a single-use token was accepted %d times", accepted)
	}
}
