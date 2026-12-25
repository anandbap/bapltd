package instances

import "testing"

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
	if err := r.Apply(`{"instance_id":"parent","status":"revoked"}`); err != nil {
		t.Fatal(err)
	}
	if r.Usable("child") {
		t.Fatal("revoking the parent through a row did not reach the child")
	}
}
