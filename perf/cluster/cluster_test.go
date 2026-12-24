package cluster

// What several control-plane nodes must do to behave as one. Device login and write approvals across
// nodes are not here yet: both need an identity provider.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// What a node says today about a grant another node issued (internal/authz/grants.go).
const otherInstance = "previous control-plane instance"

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

// --- Known gaps.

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
	knownGap(t, 3, otherInstance, c.mustSpend(t, b, c.issue(t, a, ws, 1)))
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
	knownGap(t, 3, otherInstance, check())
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
	knownGap(t, 3, otherInstance, check())
}

func TestEnrolmentCodeFromOneNodeIsRedeemedOnAnother(t *testing.T) {
	c := connect(t)
	r := c.redeem(t, c.nodes[1], c.preRegister(t, c.nodes[0]), newKey(t))
	var got error
	if r.status != http.StatusOK {
		got = fmt.Errorf("redeem on the second node: %s", r)
	}
	knownGap(t, 3, "Enrollment failed", got)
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
	knownGap(t, 3, "not listed", got)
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
	knownGap(t, 3, "counted twice", got)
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
	knownGap(t, 3, "different server epochs", got)
}
