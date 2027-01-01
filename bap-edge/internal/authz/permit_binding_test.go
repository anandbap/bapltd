package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"bap-edge/pkg/types"
)

func permitFixture(t *testing.T, dir, session string) (*ZSPEngine, *types.TaskGrant) {
	t.Helper()
	svid, _, minter, secret, err := EnsureSessionPrincipal(dir, session, "codex")
	if err != nil {
		t.Fatal(err)
	}
	e := NewZSPEngine(minter, secret)
	g := &types.TaskGrant{GrantID: "grant-" + session, SessionID: session, PrincipalSVID: svid.Subject,
		EnvelopeID: "env-" + session, ClientType: "codex", AllowedActions: []string{"git:diff"},
		AllowedResources: []string{"workspace://current"}, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
		MaxUses: 2, RemainingUses: 2}
	g.AuthoritySignature = e.signGrant(g)
	return e, g
}

func checkStoredPermit(t *testing.T, dir string, g *types.TaskGrant) error {
	t.Helper()
	if err := saveSessionGrant(dir, g.SessionID, g); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := verifyGrantChecks(dir, g.SessionID, "codex",
		[]ZSPActionCheck{{Action: "git:diff", CanonicalResource: "workspace://current"}}, "git diff", dir, false, nil)
	return err
}

func TestPermitRefusedWithLegacySignature(t *testing.T) {
	e, g := permitFixture(t, t.TempDir(), "sess-A")
	// Keep the old on-disk format independent of the current signing code.
	mac := hmac.New(sha256.New, e.pepSecret)
	fmt.Fprintf(mac, "%s|%s|%s|%s|%v|%v|%d|%d", g.GrantID, g.EnvelopeID, g.SessionID,
		g.PrincipalSVID, g.AllowedActions, g.AllowedResources, g.MaxUses, g.ExpiresAt.Unix())
	g.AuthoritySignature = hex.EncodeToString(mac.Sum(nil))
	if e.LoadGrant(g) == nil {
		t.Fatal("legacy permit accepted without a signature covering mutable state")
	}
}

func TestPermitRefusedForSameSessionOtherPrincipal(t *testing.T) {
	dir := t.TempDir()
	e, g := permitFixture(t, dir, "sess-B")
	_, a := permitFixture(t, dir, "sess-A")
	g.PrincipalSVID = a.PrincipalSVID
	g.AuthoritySignature = e.signGrant(g)
	if err := checkStoredPermit(t, dir, g); err == nil {
		t.Fatal("agent B spent agent A's permit using only a session match")
	}
}

func TestPermitRefusedAfterLinkedSessionAdded(t *testing.T) {
	e, g := permitFixture(t, t.TempDir(), "sess-A")
	g.LinkedSessionIDs = append(g.LinkedSessionIDs, "sess-B")
	if e.LoadGrant(g) == nil {
		t.Fatal("accepted an unsigned session link")
	}
}

func TestPermitRefusedAfterUsesReset(t *testing.T) {
	e, g := permitFixture(t, t.TempDir(), "sess-A")
	g.RemainingUses, g.IsBurned = 0, true
	g.AuthoritySignature = e.signGrant(g)
	for _, change := range []string{"uses", "burn", "both"} {
		copy := *g
		if change != "burn" {
			copy.RemainingUses = g.MaxUses
		}
		if change != "uses" {
			copy.IsBurned = false
		}
		if e.LoadGrant(&copy) == nil {
			t.Errorf("accepted unsigned change to %s", change)
		}
	}
}

func permitPair(t *testing.T) (string, *ZSPEngine, *types.TaskGrant, *types.TaskGrant) {
	t.Helper()
	dir := t.TempDir()
	_, parent := permitFixture(t, dir, "sess-A")
	if err := checkStoredPermit(t, dir, parent); err != nil {
		t.Fatal(err)
	}
	e, child := permitFixture(t, dir, "sess-B")
	// Exercise the persisted parent reference, including readers that ignore new fields.
	if err := json.Unmarshal([]byte(`{"parent_grant_id":"grant-sess-A","parent_session_id":"sess-A"}`), child); err != nil {
		t.Fatal(err)
	}
	child.ExpiresAt = parent.ExpiresAt.Add(-time.Second)
	child.MaxUses, child.RemainingUses = 1, 1
	child.AuthoritySignature = e.signGrant(child)
	return dir, e, parent, child
}

func TestChildPermitCannotExceedParent(t *testing.T) {
	dir, e, parent, child := permitPair(t)
	for _, field := range []string{"uses", "expiry", "actions", "resources"} {
		c := *child
		switch field {
		case "uses":
			c.MaxUses, c.RemainingUses = parent.MaxUses+1, parent.MaxUses+1
		case "expiry":
			c.ExpiresAt = parent.ExpiresAt.Add(time.Minute)
		case "actions":
			c.AllowedActions = []string{"git:diff", "git:push"}
		case "resources":
			c.AllowedResources = []string{"workspace://current", "workspace://other"}
		}
		c.AuthoritySignature = e.signGrant(&c)
		if checkStoredPermit(t, dir, &c) == nil {
			t.Errorf("child exceeded parent %s", field)
		}
	}
}

// The store copies the parent to make a child, so both carry the same grant ID.
func TestChildSharingParentGrantIDFollowsParent(t *testing.T) {
	dir, e, parent, child := permitPair(t)
	child.GrantID = parent.GrantID
	child.AuthoritySignature = e.signGrant(child)
	if err := checkStoredPermit(t, dir, child); err != nil {
		t.Fatalf("valid child refused: %v", err)
	}
	if _, err := RevokeSessionZSPGrants(dir, parent.SessionID, parent.GrantID); err != nil {
		t.Fatal(err)
	}
	if checkStoredPermit(t, dir, child) == nil {
		t.Fatal("child survived parent revocation")
	}
}

func TestRevokedParentStopsChild(t *testing.T) {
	dir, _, parent, child := permitPair(t)
	if err := checkStoredPermit(t, dir, child); err != nil {
		t.Fatalf("valid child refused: %v", err)
	}
	if n, err := RevokeSessionZSPGrants(dir, parent.SessionID, parent.GrantID); err != nil || n != 1 {
		t.Fatalf("revoked %d parents: %v", n, err)
	}
	if checkStoredPermit(t, dir, child) == nil {
		t.Fatal("child survived parent revocation")
	}
}
