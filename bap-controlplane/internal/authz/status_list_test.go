package authz

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
)

func addGrants(tm *TokenMinter, n int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for i := 0; i < n; i++ {
		tm.assignStatusLocked(&GrantClaims{GrantID: fmt.Sprintf("grant-%d", tm.nextStatusIdx)})
	}
}

func statusBit(t *testing.T, tm *TokenMinter, idx int) bool {
	t.Helper()
	tok, err := tm.StatusListToken(tm.AuthorityEpoch(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	j, err := jose.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.VerifyWithSet(tm.JWKS()); err != nil {
		t.Fatal(err)
	}
	var c struct {
		StatusList struct {
			Lst string `json:"lst"`
		} `json:"status_list"`
	}
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(c.StatusList.Lst)
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	bits, err := io.ReadAll(zr)
	if err != nil || idx/8 >= len(bits) {
		t.Fatalf("index %d is outside a list of %d bytes (%v)", idx, len(bits), err)
	}
	return bits[idx/8]&(1<<(idx%8)) != 0
}

// The signed list is cached, so what matters is when it must not be reused.
func TestStatusListReflectsRevocationsAndNewGrantsAtOnce(t *testing.T) {
	tm := NewTokenMinter("status-list-test", time.Minute)
	addGrants(tm, 10)
	if statusBit(t, tm, 3) {
		t.Fatal("a live grant is listed as revoked")
	}
	tm.RevokeGrant("grant-3", "test")
	if !statusBit(t, tm, 3) {
		t.Fatal("a revocation is missing from the list fetched right after it")
	}
	addGrants(tm, 20000)
	if statusBit(t, tm, 20009) || !statusBit(t, tm, 3) {
		t.Fatal("the list is wrong after it had to grow")
	}
	tm.RevokeGrant("grant-20009", "test")
	if !statusBit(t, tm, 20009) {
		t.Fatal("revoking a late grant did not reach the list")
	}
}

func TestExpiredGrantsAreForgotten(t *testing.T) {
	tm := NewTokenMinter("prune-test", time.Minute)
	now := time.Now()
	tm.mu.Lock()
	tm.assignStatusLocked(&GrantClaims{GrantID: "old", Exp: now.Add(-time.Hour).Unix()})
	tm.assignStatusLocked(&GrantClaims{GrantID: "old-child", Exp: now.Add(-time.Hour).Unix()})
	tm.assignStatusLocked(&GrantClaims{GrantID: "live", Exp: now.Add(time.Hour).Unix()})
	tm.grantChildren["old"] = []string{"old-child"}
	tm.grantParent["old-child"], tm.grantRoot["old-child"] = "old", "old"
	tm.mu.Unlock()
	tm.RevokeGrant("old", "test")
	tm.RevokeGrant("live", "test")
	tm.RevokeGrant("unknown-expiry", "test")

	tm.mu.Lock()
	tm.pruneExpiredLocked(now)
	left := len(tm.statusIdx) + len(tm.grantExpiry) + len(tm.grantChildren) + len(tm.grantParent) + len(tm.grantRoot)
	tm.mu.Unlock()
	if left != 2 {
		t.Fatalf("expected only the live grant's status entry and expiry to remain, found %d entries", left)
	}
	revoked := tm.ListRevokedGrants()
	if _, ok := revoked["live"]; !ok {
		t.Fatal("pruning dropped the revocation of a grant that has not expired")
	}
	if _, ok := revoked["unknown-expiry"]; !ok {
		t.Fatal("pruning dropped a revocation whose expiry is not known")
	}
	if _, ok := revoked["old"]; ok {
		t.Fatal("an expired grant's revocation was kept")
	}
}

func BenchmarkStatusListFetch(b *testing.B) {
	tm := NewTokenMinter("status-list-bench", time.Minute)
	addGrants(tm, 200_000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tm.StatusListToken(tm.AuthorityEpoch(), time.Now()); err != nil {
			b.Fatal(err)
		}
	}
}
