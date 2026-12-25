package authz

import (
	"testing"
	"time"
)

// A status list place given out by another node must be covered by this node's list, and this node
// must not hand it out again.
func TestAGrantFromAnotherNodeIsCoveredByTheStatusList(t *testing.T) {
	tm := NewTokenMinter("shared-test", time.Minute)
	floors := []int{}
	tm.Share(func([]byte, time.Time) (bool, error) { return true, nil }, func(floor int) int {
		floors = append(floors, floor)
		return floor + 2 // as if other nodes had taken two places meanwhile
	})
	far := 90000
	tm.ApplyGrants([]GrantRecord{{ID: "remote", Exp: time.Now().Add(time.Hour).Unix(), StatusIdx: &far}})
	tm.RevokeGrant("remote", "test")
	if !statusBit(t, tm, far) {
		t.Fatal("the other node's revoked grant is not in the list")
	}
	addGrants(tm, 2)
	if len(floors) != 2 || floors[0] != far+1 || floors[1] != far+4 {
		t.Fatalf("asked for places from %v; want %d and then %d", floors, far+1, far+4)
	}
}

// Every new grant would otherwise rewrite the checkpoint, and every node would read it again.
func TestANewGrantDoesNotChangeTheSharedCheckpoint(t *testing.T) {
	tm := NewTokenMinter("shared-test", time.Minute)
	tm.Share(func([]byte, time.Time) (bool, error) { return true, nil }, nil)
	before, err := tm.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	addGrants(tm, 1)
	after, err := tm.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("checkpoint changed:\n%s\n%s", before, after)
	}
}

// The record of a grant says which agent instance holds it, so that any node can revoke it with the
// instance.
func TestAGrantRecordNamesItsInstance(t *testing.T) {
	tm := NewTokenMinter("shared-test", time.Minute)
	tm.Share(func([]byte, time.Time) (bool, error) { return true, nil }, nil)
	tm.mu.Lock()
	tm.assignStatusLocked(&GrantClaims{GrantID: "g", Instance: "spiffe://x", Exp: time.Now().Add(time.Hour).Unix()})
	tm.mu.Unlock()
	records := tm.ChangedGrants()
	if len(records) != 1 || records[0].Instance != "spiffe://x" {
		t.Fatalf("records: %+v", records)
	}
}
