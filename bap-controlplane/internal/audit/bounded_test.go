package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestAuditStore_BoundedInMemoryEviction(t *testing.T) {
	store := NewStore()
	store.SetMaxInMemory(5)

	for i := 0; i < 12; i++ {
		n, err := store.Ingest([]Event{{
			EventID:     fmt.Sprintf("ev-%02d", i),
			SessionID:   "sess-mem",
			Timestamp:   "2026-12-18T02:00:00Z",
			Source:      "claude-code",
			Executable:  "git",
			FullCommand: "git status",
			Decision:    "allow",
		}})
		if err != nil || n != 1 {
			t.Fatalf("ingest %d failed: n=%d err=%v", i, n, err)
		}
	}

	if got := store.InMemoryCount(); got != 5 {
		t.Fatalf("expected 5 events in memory, got %d", got)
	}
	if got := store.TotalCount(); got != 12 {
		t.Fatalf("expected 12 total events, got %d", got)
	}
	if valid, err := store.VerifyAppend(); !valid || err != nil {
		t.Fatalf("VerifyAppend failed after eviction: %v", err)
	}
	if valid, err := store.VerifyChain(); !valid || err != nil {
		t.Fatalf("VerifyChain failed after eviction: %v", err)
	}
}

func TestAuditStore_BoundedWithSQLiteFallback(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE authority_audit (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL, session_id TEXT NOT NULL DEFAULT '');
CREATE INDEX idx_authority_audit_session_id ON authority_audit(session_id, sequence);`); err != nil {
		t.Fatal(err)
	}

	store := NewStore()
	store.SetMaxInMemory(4)
	store.AttachDB(db)

	committed := 0
	for i := 0; i < 10; i++ {
		sess := "sess-new"
		if i < 3 {
			sess = "sess-old"
		}
		if _, err := store.Ingest([]Event{{
			EventID:     fmt.Sprintf("ev-%02d", i),
			SessionID:   sess,
			Timestamp:   "2026-12-18T02:00:00Z",
			Source:      "claude-code",
			Executable:  "git",
			FullCommand: "git status",
			Decision:    "allow",
		}}); err != nil {
			t.Fatal(err)
		}
		suffix, total, err := store.CheckpointSuffix(committed)
		if err != nil {
			t.Fatalf("CheckpointSuffix(%d): %v", committed, err)
		}
		for j, ev := range suffix {
			raw, _ := json.Marshal(ev)
			if _, err := db.Exec(`INSERT INTO authority_audit(sequence,event_id,payload,session_id) VALUES(?,?,?,?)`, committed+j+1, ev.EventID, raw, ev.SessionID); err != nil {
				t.Fatal(err)
			}
		}
		committed = total
		store.TrimCommitted(committed)
	}

	if got := store.InMemoryCount(); got != 4 {
		t.Fatalf("expected 4 events in RAM, got %d", got)
	}
	if got := store.TotalCount(); got != 10 {
		t.Fatalf("expected 10 total events, got %d", got)
	}

	// Evicted event ID must still be deduplicated via SQLite.
	if dup, err := store.Ingest([]Event{{EventID: "ev-00", SessionID: "sess-old", Decision: "allow"}}); err != nil || dup != 0 {
		t.Fatalf("expected evicted duplicate ev-00 to be skipped, got dup=%d err=%v", dup, err)
	}

	// Evicted session must still be queryable via ListBySession.
	oldSess := store.ListBySession("sess-old")
	if len(oldSess) != 3 || oldSess[0].EventID != "ev-00" || oldSess[2].EventID != "ev-02" {
		t.Fatalf("expected 3 evicted events for sess-old, got %d", len(oldSess))
	}

	// List(10) must combine SQLite prefix + in-memory tail in order.
	all := store.List(10)
	if len(all) != 10 || all[0].EventID != "ev-00" || all[9].EventID != "ev-09" {
		t.Fatalf("expected 10 ordered events from List(10), got %d", len(all))
	}

	// Full chain verification must succeed across SQLite prefix + RAM tail.
	if valid, err := store.VerifyChain(); !valid || err != nil {
		t.Fatalf("VerifyChain failed across SQLite+RAM: %v", err)
	}
	if valid, err := store.VerifyAppend(); !valid || err != nil {
		t.Fatalf("VerifyAppend failed across SQLite+RAM: %v", err)
	}
}
