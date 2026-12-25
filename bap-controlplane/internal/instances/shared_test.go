package instances

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestAppliedRowsJoinAndUpdateTheRegistry(t *testing.T) {
	r := New()
	for _, row := range []string{
		`{"instance_id":"parent","status":"active"}`,
		`{"instance_id":"child","parent":"parent","status":"active"}`,
		`{"instance_id":"child","parent":"parent","status":"active"}`,
	} {
		if err := r.Apply(row); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.kids["parent"]) != 1 {
		t.Fatalf("children of the parent: %v", r.kids["parent"])
	}
	if !r.Usable("child") {
		t.Fatal("an applied instance is not usable")
	}
	r.RecordGrant("parent", "grant", time.Now().Add(time.Hour))
	if err := r.Apply(`{"instance_id":"parent","status":"revoked"}`); err != nil {
		t.Fatal(err)
	}
	if r.Usable("child") {
		t.Fatal("revoking the parent through a row did not reach the child")
	}
	// The row carries no grants; the ones already known must still be there to revoke.
	if got, _ := r.Get("parent"); !slices.Equal(got.Grants, []string{"grant"}) {
		t.Fatalf("grants after a row was applied: %v", got.Grants)
	}
}

// The list is what revoking an instance revokes. It must hold every grant still in date, once, and
// not every grant there ever was.
func TestExpiredGrantsLeaveTheList(t *testing.T) {
	r := New()
	if err := r.Apply(`{"instance_id":"i","status":"active","grants":["from-an-earlier-version"]}`); err != nil {
		t.Fatal(err)
	}
	live := time.Now().Add(time.Hour)
	r.RecordGrant("i", "live", live)
	r.RecordGrant("i", "live", live) // the same record read again
	for n := range 1000 {
		r.RecordGrant("i", "old-"+strconv.Itoa(n), time.Now().Add(-time.Hour))
	}
	got, _ := r.Get("i")
	count := 0
	for _, g := range got.Grants {
		if g == "live" {
			count++
		}
	}
	if count != 1 || !slices.Contains(got.Grants, "from-an-earlier-version") {
		t.Fatalf("live %d times, earlier grant kept %v", count, slices.Contains(got.Grants, "from-an-earlier-version"))
	}
	if len(got.Grants) > 200 {
		t.Fatalf("%d entries after 1000 expired grants", len(got.Grants))
	}
	_, revoke, err := r.RevokeSubtree("i", "test")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(revoke)
	if want := []string{"from-an-earlier-version", "live"}; !slices.Equal(revoke, want) {
		t.Fatalf("revoking returned %d grants, want those still in date", len(revoke))
	}
}
