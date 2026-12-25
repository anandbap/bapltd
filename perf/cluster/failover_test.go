package cluster

// What the cluster must keep doing when a node dies or the database restarts. run.sh does the
// killing: the test asks for each step by creating a file and waits for the matching ".done" file.

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func act(t *testing.T, dir, step string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, step), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, step+".done")); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("run.sh did not do %q", step)
		}
	}
}

// refusesSpent waits until a node can again give a definite answer about a spent grant, and requires
// that answer to be a refusal.
func (c cluster) refusesSpent(t *testing.T, node string, spent grant) {
	t.Helper()
	start := time.Now()
	for {
		refusal, failure := c.spend(node, spent)
		// A node that cannot reach the database must fail the request, never refuse for that reason.
		if failure == nil && refusal != nil && !strings.Contains(refusal.Error(), "maximum allowed uses") {
			t.Fatalf("%s refused for another reason: %v", node, refusal)
		}
		if failure == nil {
			if refusal == nil {
				t.Fatalf("%s allowed a spent single-use grant again", node)
			}
			t.Logf("%s answered after %v: %v", node, time.Since(start).Round(100*time.Millisecond), refusal)
			return
		}
		if time.Since(start) > 90*time.Second {
			t.Fatalf("%s did not recover: %v", node, failure)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (c cluster) epoch(t *testing.T, node string) string {
	t.Helper()
	return c.call(t, node, "GET", "/health", nil, "").header.Get("X-BAP-Server-Epoch")
}

func TestFailover(t *testing.T) {
	dir := os.Getenv("BAP_FAILOVER_DIR")
	if dir == "" {
		t.Skip("BAP_FAILOVER_DIR is not set: run.sh failover sets it")
	}
	c := connect(t)
	a, b, third := c.nodes[0], c.nodes[1], c.nodes[2]
	ws := c.enroll(t, a)
	epoch := c.epoch(t, a)

	const spenders = 4
	grants := make([]grant, 400)
	for i := range grants {
		grants[i] = c.issue(t, a, ws, 1)
	}
	unspent, revoked := c.issue(t, a, ws, 1), c.issue(t, a, ws, 3)
	held := c.issue(t, a, ws, 10) // its instance is revoked after the node that issued it has restarted
	claims, err := jwtClaims(revoked.token)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.admin(t, a, "POST", "/api/v1/grants/revoke", map[string]any{"grant_id": claims["jti"]}); r.status != http.StatusOK {
		t.Fatalf("revoke: %s", r)
	}

	// Kill the first node while it is spending grants. A spend it acknowledged must stay spent.
	acked := make([]bool, len(grants)) // each entry has one writer
	var ackedCount atomic.Int64
	var wg sync.WaitGroup
	busy, finished := make(chan struct{}), make(chan struct{})
	for w := range spenders {
		wg.Go(func() {
			for i := w; i < len(grants); i += spenders {
				refusal, failure := c.spend(a, grants[i])
				if failure == nil && refusal != nil {
					t.Errorf("a fresh grant was refused: %v", refusal)
				}
				if failure == nil && refusal == nil {
					acked[i] = true
					if ackedCount.Add(1) == 20 {
						close(busy)
					}
				}
				time.Sleep(30 * time.Millisecond)
			}
		})
	}
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-busy:
	case <-finished:
		t.Fatal("the first node did not acknowledge 20 spends")
	}
	act(t, dir, "kill-cp1")
	c.refusesSpent(t, b, grants[0])
	<-finished
	if ackedCount.Load() == int64(len(grants)) {
		t.Fatal("every spend was acknowledged: the node was not killed in time")
	}

	lost := 0
	for i, g := range grants {
		refusal := c.mustSpend(t, b, g)
		switch {
		case acked[i] && refusal == nil:
			t.Fatalf("grant %d was acknowledged twice", i)
		case !acked[i] && refusal != nil:
			lost++ // committed, but the answer never arrived
		case !acked[i] && c.mustSpend(t, third, g) == nil:
			t.Fatalf("grant %d was allowed twice after the failover", i)
		}
	}
	t.Logf("%d spends acknowledged before the kill, %d committed without an answer", ackedCount.Load(), lost)
	// Each spender had at most one request in the air when the node died.
	if lost > spenders {
		t.Fatalf("%d grants that were never acknowledged are refused: only %d can have been spent", lost, spenders)
	}
	if refusal := c.mustSpend(t, b, unspent); refusal != nil {
		t.Fatalf("a grant from the dead node does not work on another: %v", refusal)
	}
	if c.mustSpend(t, third, revoked) == nil {
		t.Fatal("a revocation made on the dead node was lost")
	}
	for range 2 * len(c.nodes) {
		if refusal := c.mustSpend(t, c.lb, c.issue(t, c.lb, ws, 1)); refusal != nil {
			t.Fatalf("through the load balancer with a node down: %v", refusal)
		}
	}

	// A node that comes back must learn what happened while it was away.
	whileDown := c.issue(t, b, ws, 1)
	if refusal := c.mustSpend(t, b, whileDown); refusal != nil {
		t.Fatal(refusal)
	}
	act(t, dir, "start-cp1")
	connect(t)
	// The load balancer must reach it again. A retried request lists two addresses.
	seen := map[string]bool{}
	for range 4 * len(c.nodes) {
		if up := c.call(t, c.lb, "GET", "/health", nil, "").header.Get("X-Upstream"); !strings.Contains(up, ",") {
			seen[up] = true
		}
	}
	if len(seen) != len(c.nodes) {
		t.Fatalf("after the restart the load balancer reaches %d of %d nodes: %v", len(seen), len(c.nodes), seen)
	}
	c.refusesSpent(t, a, whileDown)
	if r := c.admin(t, a, "POST", "/api/v1/instances/revoke", map[string]any{"instance_id": held.instance}); r.status != http.StatusOK {
		t.Fatalf("revoke an instance on the restarted node: %s", r)
	}
	for _, node := range c.nodes {
		if c.mustSpend(t, node, held) == nil {
			t.Fatalf("%s allowed a grant whose instance the restarted node revoked", node)
		}
	}
	if got := c.epoch(t, a); got != epoch {
		t.Fatalf("the restarted node changed the server epoch from %q to %q", epoch, got)
	}

	// The database restarts. No node is restarted.
	act(t, dir, "restart-cpdb")
	for _, node := range c.nodes {
		c.refusesSpent(t, node, grants[0])
		if refusal := c.mustSpend(t, node, c.issue(t, node, ws, 1)); refusal != nil {
			t.Fatalf("%s after the database restart: %v", node, refusal)
		}
		c.refusesSpent(t, node, whileDown)
		if c.mustSpend(t, node, revoked) == nil {
			t.Fatalf("%s lost a revocation over the database restart", node)
		}
	}
}
