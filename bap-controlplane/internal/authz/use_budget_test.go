package authz

import (
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

// family mints a root grant with the given use limit, and a way to delegate from any grant in it.
func family(t *testing.T, uses int) (*TokenMinter, string, func(parent string, uses int) (string, error)) {
	t.Helper()
	minter := NewTokenMinter("use-budget-test-secret-key-32bytes!", 15*time.Minute)
	agent := &types.RegisteredAgent{AgentID: "root", AppID: "app", PermittedScopes: []string{"git:read"}}
	root, _, _, err := minter.MintWithDetails(agent, "hash", nil, "", "git:read", "repo/path", &types.GrantConstraints{MaxUses: uses}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	delegate := func(parent string, uses int) (string, error) {
		var limits *types.GrantConstraints
		if uses > 0 {
			limits = &types.GrantConstraints{MaxUses: uses}
		}
		token, _, _, _, err := minter.DelegateAttenuatedChild(parent, &types.RegisteredAgent{AgentID: "child"}, nil, "", "", "", limits, 5)
		return token, err
	}
	return minter, root, delegate
}

// spend presents a grant once and reports whether it was accepted.
func spend(t *testing.T, minter *TokenMinter, token string) bool {
	t.Helper()
	_, err := minter.ConsumeWithDetails(token, "git:read", "repo/path", "")
	if err != nil && !strings.Contains(err.Error(), "exceeded maximum allowed uses") {
		t.Fatalf("refused for another reason: %v", err)
	}
	return err == nil
}

func mustDelegate(t *testing.T, delegate func(string, int) (string, error), parent string, uses int) string {
	t.Helper()
	token, err := delegate(parent, uses)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestSingleUseGrantStaysSingleUseThroughDelegation(t *testing.T) {
	minter, root, delegate := family(t, 1)
	first := mustDelegate(t, delegate, root, 0)
	second := mustDelegate(t, delegate, root, 0)

	if !spend(t, minter, first) {
		t.Fatal("the first child was refused")
	}
	if spend(t, minter, second) || spend(t, minter, root) || spend(t, minter, first) {
		t.Error("a single-use grant was used more than once")
	}
	if _, err := delegate(root, 0); err == nil || !strings.Contains(err.Error(), "no uses left") {
		t.Errorf("a spent grant delegated: %v", err)
	}
}

func TestChildrenShareTheParentsUses(t *testing.T) {
	minter, root, delegate := family(t, 3)
	a := mustDelegate(t, delegate, root, 2)
	b := mustDelegate(t, delegate, root, 2)

	if !spend(t, minter, a) || !spend(t, minter, a) {
		t.Fatal("a child was refused within its own limit")
	}
	if spend(t, minter, a) {
		t.Error("a child exceeded its own limit")
	}
	if !spend(t, minter, b) {
		t.Fatal("the family's last use was refused")
	}
	if spend(t, minter, b) || spend(t, minter, root) {
		t.Error("the family exceeded the root grant's limit")
	}
}

func TestGrandchildrenCountAgainstEveryAncestor(t *testing.T) {
	minter, root, delegate := family(t, 3)
	child := mustDelegate(t, delegate, root, 2)
	grandchild := mustDelegate(t, delegate, child, 2)

	if !spend(t, minter, grandchild) || !spend(t, minter, grandchild) {
		t.Fatal("the grandchild was refused within every limit")
	}
	if spend(t, minter, child) {
		t.Error("a child was used after its descendant spent its limit")
	}
	if _, err := delegate(child, 0); err == nil {
		t.Error("a spent child delegated")
	}
	if !spend(t, minter, root) {
		t.Fatal("the root's last use was refused")
	}
	if spend(t, minter, root) {
		t.Error("the root exceeded its limit")
	}
}

func TestRefusedChildSpendsNothing(t *testing.T) {
	minter, root, delegate := family(t, 1)
	child := mustDelegate(t, delegate, root, 0)
	if _, err := minter.ConsumeWithDetails(child, "git:read", "repo/other", ""); err == nil {
		t.Fatal("the child reached another resource")
	}
	if !spend(t, minter, root) {
		t.Error("a refused attempt spent the parent's use")
	}
}
