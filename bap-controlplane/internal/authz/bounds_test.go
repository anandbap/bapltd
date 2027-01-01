package authz

import (
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestResourceWithin(t *testing.T) {
	for _, tc := range []struct {
		granted, requested string
		want               bool
	}{
		{"/api/issues/1", "/api/issues/1", true},
		{"/api/issues/1", "/api/issues/1/comments", false},
		{"/api/issues/1", "/api/issues/1?fields=title", false},
		{"/api/issues/1", "/API/issues/1", false},
		{"/api/issues/1/*", "/api/issues/1/comments", true},
		{"/api/issues/1", "/api/issues/10", false},
		{"/api/issues/1", "/api/issues/1-admin", false},
		{"/api/issues/1", "/api/issues", false},
		{"/api/issues/1", "/api/issues/1/../2", false},
		{"/api/issues/1", "/api/issues/1/%2e%2e/2", false},
		{"/api/issues/1", "/api/issues/1/%zz", false},
		{"/workspace/*", "/workspace/src/main.go", true},
		{"/workspace/*", "/workspace-evil/main.go", false},
		{"/workspace/*", "/workspace/../etc/passwd", false},
		{"/workspace/src/*", "/workspace/src-evil", false},
		{"repo*", "repository", true},
		{"*", "anything", true},
	} {
		if got := resourceWithin(tc.granted, tc.requested); got != tc.want {
			t.Errorf("resourceWithin(%q, %q) = %v, want %v", tc.granted, tc.requested, got, tc.want)
		}
	}
}

func TestConsumeRejectsSiblingResource(t *testing.T) {
	minter := NewTokenMinter("test-secret", time.Minute)
	agent := &types.RegisteredAgent{AgentID: "a", PermittedScopes: []string{"api:write"}}
	token, _, _, err := minter.MintWithDetails(agent, "hash", nil, "s", "issue.update", "/api/issues/1", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := minter.ConsumeWithDetails(token, "issue.update", "/api/issues/10", "s"); err == nil {
		t.Fatal("grant for issue 1 authorized issue 10")
	}
	// A refused attempt must not spend the grant.
	if _, err := minter.ConsumeWithDetails(token, "issue.update", "/api/issues/1", "s"); err != nil {
		t.Fatalf("intended resource refused: %v", err)
	}
}

func TestMintRejectsUnboundedTargetsForScopedAgents(t *testing.T) {
	minter := NewTokenMinter("test-secret", time.Minute)
	scoped := &types.RegisteredAgent{AgentID: "a", PermittedScopes: []string{"api:read"}}
	for _, target := range [][2]string{{"*", "/api/x"}, {"read", "*"}, {"read", "/*"}, {"read", "/"}, {"read", "**"}} {
		if _, _, _, err := minter.MintWithDetails(scoped, "hash", nil, "s", target[0], target[1], nil, "v1"); err == nil {
			t.Errorf("scoped agent minted action %q resource %q", target[0], target[1])
		}
	}
	unbounded := &types.RegisteredAgent{AgentID: "b", PermittedScopes: []string{"*"}}
	if _, _, _, err := minter.MintWithDetails(unbounded, "hash", nil, "s", "*", "*", nil, "v1"); err != nil {
		t.Fatalf("agent registered with * was refused: %v", err)
	}
}

func TestGrantActionMustBeWithinPermittedScopes(t *testing.T) {
	minter := NewTokenMinter("test-secret", time.Minute)
	agent := &types.RegisteredAgent{AgentID: "a", PermittedScopes: []string{"api:read", "git:read", "deploy:*"}}
	mint := func(of *types.RegisteredAgent, scopes []string, action string) error {
		_, _, _, err := minter.MintWithDetails(of, "hash", scopes, "s", action, "/api/x", nil, "v1")
		return err
	}
	for _, action := range []string{"", "git:read", "GIT:READ", "deploy:staging", "financial.records.read"} {
		if err := mint(agent, nil, action); err != nil {
			t.Errorf("permitted action %q refused: %v", action, err)
		}
	}
	for _, action := range []string{"git:write", "financial.records.write", "core_banking.transfer", "credential.exchange", "cli:exec"} {
		if err := mint(agent, nil, action); err == nil {
			t.Errorf("action %q was granted", action)
		}
		// Asking for fewer scopes does not open anything the registration lacks.
		if err := mint(agent, []string{"git:read"}, action); err == nil {
			t.Errorf("action %q was granted with narrowed scopes", action)
		}
	}
	// An unassigned workstation has no implicit execution rights.
	bare := &types.RegisteredAgent{AgentID: "b"}
	if err := mint(bare, nil, "cli:exec"); err == nil {
		t.Error("agent without scopes was granted cli:exec")
	}
	if err := mint(bare, nil, "git:read"); err == nil {
		t.Error("agent without scopes was granted git:read")
	}
	bare.PermittedScopes = []string{"cli:exec"}
	if err := mint(bare, nil, "cli:exec"); err != nil {
		t.Errorf("explicitly assigned scope refused: %v", err)
	}
}

func TestDelegatedActionMustBeWithinChildScopes(t *testing.T) {
	minter := NewTokenMinter("test-secret", time.Minute)
	parent := &types.RegisteredAgent{AgentID: "parent", PermittedScopes: []string{"git:read", "git:write"}}
	unnamed, _, _, err := minter.MintWithDetails(parent, "hash", nil, "p", "", "", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	delegate := func(scopes []string, action string) error {
		_, _, _, _, err := minter.DelegateAttenuatedChild(unnamed, &types.RegisteredAgent{AgentID: "child"}, scopes, "c", action, "repo/path", nil, 1)
		return err
	}
	if err := delegate(nil, "git:write"); err != nil {
		t.Errorf("action within the parent's scopes refused: %v", err)
	}
	if err := delegate(nil, "core_banking.transfer"); err == nil {
		t.Error("child gained an action outside the parent's scopes")
	}
	if err := delegate([]string{"git:read"}, "git:write"); err == nil {
		t.Error("child gained an action outside its own scopes")
	}
}

func TestDelegationCannotWidenParent(t *testing.T) {
	minter := NewTokenMinter("test-secret", time.Minute)
	parent := &types.RegisteredAgent{AgentID: "parent", PermittedScopes: []string{"api:read"}}
	child := &types.RegisteredAgent{AgentID: "child"}
	delegate := func(token, action, resource string, limits *types.GrantConstraints) (*GrantClaims, error) {
		_, _, _, claims, err := minter.DelegateAttenuatedChild(token, child, nil, "c", action, resource, limits, 1)
		return claims, err
	}

	unscoped, _, _, err := minter.MintWithDetails(parent, "hash", nil, "p", "", "", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(unscoped, "*", "", nil); err == nil {
		t.Error("child gained a wildcard action from a parent without one")
	}
	if _, err := delegate(unscoped, "", "*", nil); err == nil {
		t.Error("child gained a wildcard resource from a parent without one")
	}

	single, _, _, err := minter.MintWithDetails(parent, "hash", nil, "p", "item.read", "/api/x", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(single, "", "", &types.GrantConstraints{MaxUses: 2}); err == nil {
		t.Error("single-use parent delegated a multi-use child")
	}

	// Older parents can carry amount limits. Preserve narrowing, but never sign the result.
	legacy := &types.GrantConstraints{MaxUses: 3, MaxAmount: 50}
	if tok, _, id, err := minter.MintWithDetails(parent, "hash", nil, "p", "item.read", "/api/x", legacy, "v1"); err == nil || tok != "" || id != "" {
		t.Fatal("issued a grant with an unsupported amount limit")
	}
	if _, err := attenuateConstraints(legacy, &types.GrantConstraints{MaxAmount: 51}); err == nil {
		t.Error("child exceeded parent max_amount")
	}
	inherited, err := attenuateConstraints(legacy, &types.GrantConstraints{MaxUses: 2})
	if err != nil || inherited == nil || inherited.MaxUses != 2 || inherited.MaxAmount != 50 {
		t.Fatalf("child constraints = %+v, want 2 uses and inherited amount 50, err = %v", inherited, err)
	}
	if tok, err := minter.sign(&GrantClaims{TokenUse: "grant", Constraints: inherited}); err == nil || tok != "" {
		t.Fatal("signed an inherited amount limit")
	}

	capped, _, _, err := minter.MintWithDetails(parent, "hash", nil, "p", "item.read", "/api/x", &types.GrantConstraints{MaxUses: 3}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(capped, "", "", &types.GrantConstraints{MaxAmount: 51}); err == nil {
		t.Error("child acquired an unsupported amount limit")
	}
	claims, err := delegate(capped, "", "", &types.GrantConstraints{MaxUses: 2})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Constraints == nil || claims.Constraints.MaxUses != 2 || claims.Constraints.MaxAmount != 0 {
		t.Fatalf("child constraints = %+v, want 2 uses and no amount limit", claims.Constraints)
	}

	workstation, _, err := minter.MintWorkstationSession(parent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(workstation, "read", "/api/x", nil); err == nil {
		t.Error("workstation identity was delegated into an execution grant")
	}
}
