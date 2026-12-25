package instances

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestInstancesSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "i.db")
	open := func() *Registry {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		r := New()
		if err := r.Persist(db); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r1 := open()
	root, err := r1.Register(Request{Host: "h", Definition: "claude-code", JKT: "k1", PublicKey: "p1", Claim: AssuranceProcess})
	if err != nil {
		t.Fatal(err)
	}
	kid, err := r1.Register(Request{Host: "h", Definition: "sub", Parent: root.ID, JKT: "k2", PublicKey: "p2", Claim: AssuranceProcess})
	if err != nil {
		t.Fatal(err)
	}
	r1.RecordGrant(root.ID, "grant-1", time.Now().Add(time.Hour))

	r2 := open() // the control plane restarted
	if got, ok := r2.Get(kid.ID); !ok || got.Parent != root.ID || !r2.Usable(kid.ID) {
		t.Fatalf("child after restart: %+v ok=%v", got, ok)
	}
	// Not in the row: a grant stops working when a single node restarts, and nodes that share a database
	// keep each grant in a record of its own.
	if got, _ := r2.Get(root.ID); len(got.Grants) != 0 {
		t.Fatalf("grants after restart: %v", got.Grants)
	}
	if _, _, err := r2.RevokeSubtree(root.ID, "test"); err != nil {
		t.Fatal(err)
	}
	r3 := open()
	if r3.Usable(kid.ID) || r3.Usable(root.ID) {
		t.Fatal("a revoked subtree must stay revoked after a restart")
	}
}
