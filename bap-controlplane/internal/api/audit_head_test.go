package api

import (
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
)

func headFixture(t *testing.T, commands ...string) (*policy.Signer, []audit.Event) {
	t.Helper()
	signer, err := policy.LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return signer, loggedEvents(t, commands...)
}

func loggedEvents(t *testing.T, commands ...string) []audit.Event {
	t.Helper()
	store := audit.NewStore()
	var out []audit.Event
	for i, command := range commands {
		accepted, err := store.IngestAccepted([]audit.Event{{EventID: "e" + string(rune('0'+i)), Timestamp: "2027-01-01T00:00:00Z", FullCommand: command, Decision: "allow"}})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, accepted...)
	}
	return out
}

func TestRewrittenChainFailsSignedHead(t *testing.T) {
	signer, events := headFixture(t, "one", "two", "three")
	head := signHead(signer, len(events), events[len(events)-1].EventHash, time.Now())
	if err := verifyHead(head, signer, events); err != nil {
		t.Fatalf("the untouched log: %v", err)
	}
	// Changed, then every hash recomputed: a chain that verifies on its own.
	rewritten := loggedEvents(t, "one", "something else", "three")
	if verifyHead(head, signer, rewritten) == nil {
		t.Fatal("a rewritten chain matched the signed head")
	}
	other, _ := headFixture(t)
	forged := signHead(other, len(rewritten), rewritten[len(rewritten)-1].EventHash, time.Now())
	if verifyHead(forged, signer, rewritten) == nil {
		t.Fatal("a head signed with another key was accepted")
	}
}

func TestTruncatedLogDetected(t *testing.T) {
	signer, events := headFixture(t, "one", "two", "three")
	head := signHead(signer, len(events), events[len(events)-1].EventHash, time.Now())
	if verifyHead(head, signer, events[:2]) == nil {
		t.Fatal("a log cut short matched the signed head")
	}
	if err := verifyHead(head, signer, append(events, audit.Event{EventHash: "later"})); err != nil {
		t.Fatalf("entries added after the signature: %v", err)
	}
}
