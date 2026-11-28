package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"bap-controlplane/internal/writeapproval"
)

func testWrite(digit string) writeapproval.Operation {
	return writeapproval.Operation{Subject: "agent", InstanceID: "machine", SessionID: "session",
		Action: "core_banking.transfer", Resource: "/api/v1/core-banking/transfer", Digest: "sha256:" + strings.Repeat(digit, 64)}
}

func commit(t *testing.T, s *Server) {
	t.Helper()
	if w := call(s, "GET", "/health", nil, nil); w.Code != 200 || w.Header().Get("X-BAP-Durability") != "committed" {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestWriteApprovalsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	for _, digit := range []string{"a", "b"} {
		r, err := s.writeApprovals.Open(testWrite(digit))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.writeApprovals.Decide(r.ID, true, "approver@example.test", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.writeApprovals.Use(testWrite("a"), "grant-1"); err != nil {
		t.Fatal(err)
	}
	pending, err := s.writeApprovals.Open(testWrite("c"))
	if err != nil {
		t.Fatal(err)
	}
	commit(t, s)
	s.sessionStore.Close()

	restarted := durableFixture(t, dir)
	if _, err := restarted.writeApprovals.Use(testWrite("a"), "grant-2"); !errors.Is(err, writeapproval.ErrNoApproval) {
		t.Fatalf("a used approval came back: %v", err)
	}
	if used, err := restarted.writeApprovals.Use(testWrite("b"), "grant-3"); err != nil || used.DecidedBy != "approver@example.test" {
		t.Fatalf("approval lost: %+v %v", used, err)
	}
	if got, err := restarted.writeApprovals.Get(pending.ID); err != nil || got.Status != writeapproval.Pending {
		t.Fatalf("pending request lost: %+v %v", got, err)
	}
}

// dropFromCheckpoint rewrites the stored checkpoint without one store, with a matching digest.
func dropFromCheckpoint(t *testing.T, s *Server, store string) {
	t.Helper()
	var raw []byte
	if err := s.durable.db.QueryRow(`SELECT payload FROM authority_checkpoint WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var checkpoint authorityCheckpoint
	if err := json.Unmarshal(raw, &checkpoint); err != nil {
		t.Fatal(err)
	}
	if len(checkpoint.Stores[store]) == 0 {
		t.Fatalf("checkpoint has no %s to drop", store)
	}
	delete(checkpoint.Stores, store)
	raw, err := json.Marshal(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.durable.db.Exec(`UPDATE authority_checkpoint SET payload=?,digest=? WHERE id=1`, raw, fmt.Sprintf("%x", sha256.Sum256(raw))); err != nil {
		t.Fatal(err)
	}
}

func TestOlderCheckpointWithoutWriteApprovalsLoads(t *testing.T) {
	dir := t.TempDir()
	s := durableFixture(t, dir)
	commit(t, s)
	dropFromCheckpoint(t, s, "write_approvals")
	s.sessionStore.Close()
	restarted := durableFixture(t, dir)
	if got := restarted.writeApprovals.List(); len(got) != 0 {
		t.Fatalf("approvals from nowhere: %+v", got)
	}

	// A store that has always been there is still required.
	dropFromCheckpoint(t, restarted, "escalations")
	if err := restarted.EnableDurability(false); err == nil || !strings.Contains(err.Error(), "escalations") {
		t.Fatalf("checkpoint without escalations: %v", err)
	}
}
