package api

import (
	"path/filepath"
	"testing"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/otc"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/registry"
	"bap-controlplane/internal/session"
)

// A new installation starts with grant rules enforced and agents needing approval. One that already
// has an authority keeps what it had.
func TestOnlyANewInstallStartsStrict(t *testing.T) {
	start := func(dir string, newInstall bool) policy.GrantRules {
		t.Helper()
		sessions, err := session.NewStoreWithDB(filepath.Join(dir, "authority.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer sessions.Close()
		pol := policy.NewStore("permit(principal, action, resource);", "{}")
		signer, err := policy.LoadOrCreateSigner(dir)
		if err != nil {
			t.Fatal(err)
		}
		pol.SetSigner(signer)
		s := NewServer(registry.NewStore("bap.internal"), otc.NewStore(), authz.NewTokenMinter("stable-test-secret-long-enough-for-pilot", time.Minute), pol, nil, sessions)
		if newInstall {
			s.StartStrict()
		}
		if err := s.EnableDurability(true); err != nil {
			t.Fatal(err)
		}
		return s.policyStore.GrantRules()
	}
	strict := func(g policy.GrantRules) bool { return g.Enforce && g.ApprovalRequired() }

	fresh := t.TempDir()
	if g := start(fresh, true); !strict(g) {
		t.Fatalf("a new install: %+v", g)
	}
	if g := start(fresh, false); !strict(g) {
		t.Fatalf("the defaults did not survive a restart: %+v", g)
	}
	existing := t.TempDir()
	start(existing, false)
	if g := start(existing, true); g.Enforce || g.ApprovalRequired() {
		t.Fatalf("an existing install was changed: %+v", g)
	}
}
