package authz

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestRememberedSignatureSkipsNoOtherCheck(t *testing.T) {
	tm := NewTokenMinter("test-secret", time.Minute)
	agent := &types.RegisteredAgent{AgentID: "a", PermittedScopes: []string{"api:write"}}
	token, _, id, err := tm.MintWithDetails(agent, "hash", nil, "s", "issue.update", "/api/issues/1", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(token); err != nil {
		t.Fatal(err)
	}
	if _, ok := tm.verified.kid(token); !ok {
		t.Fatal("a verified token was not remembered")
	}

	i := strings.LastIndexByte(token, '.') + 1
	other := byte('A')
	if token[i] == other {
		other = 'B'
	}
	if _, err := tm.Verify(token[:i] + string(other) + token[i+1:]); err == nil {
		t.Fatal("a changed signature was accepted")
	}

	tm.RevokeGrant(id, "test")
	if _, err := tm.Verify(token); err == nil {
		t.Fatal("a revoked grant was accepted")
	}
}

func TestRememberedSignaturesAreBounded(t *testing.T) {
	var v verifiedSignatures
	for i := 0; i < 3*verifiedCacheSize; i++ {
		v.remember(fmt.Sprint(i), "k")
	}
	if n := len(v.current) + len(v.previous); n > 2*verifiedCacheSize {
		t.Fatalf("kept %d", n)
	}
}
