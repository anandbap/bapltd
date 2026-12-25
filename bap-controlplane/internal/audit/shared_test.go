package audit

import "testing"

func TestRebaseKeepsOneChain(t *testing.T) {
	a, b := NewStore(), NewStore()
	first, err := a.IngestAccepted([]Event{{EventID: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Rebase(0, first, false); err != nil {
		t.Fatal(err)
	}
	remote, _ := b.IngestAccepted([]Event{{EventID: "2"}})
	_, _ = a.Ingest([]Event{{EventID: "3"}}) // accepted on a, not yet committed
	if err := a.Rebase(1, remote, false); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.VerifyChain(); !ok {
		t.Fatal(err)
	}
	got := a.List(0)
	if len(got) != 3 || got[1].EventID != "2" || got[2].EventID != "3" {
		t.Fatalf("order: %v", got)
	}
	if err := a.Rebase(2, nil, true); err != nil || a.TotalCount() != 2 {
		t.Fatalf("discard: %v, %d", err, a.TotalCount())
	}
}
