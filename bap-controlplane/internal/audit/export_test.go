package audit

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func exportEvent(i int) Event {
	return Event{EventID: fmt.Sprintf("x-%d", i), Timestamp: "2026-12-30T10:00:00Z", Source: "claude-code",
		Executable: "git", FullCommand: fmt.Sprintf("git status %d", i), Decision: "allow",
		UserPrompt: "SECRET-prompt", AgentResponse: "SECRET-reply"}
}

// databaseStore holds three events, only one of them in memory.
func databaseStore(t *testing.T) (*Store, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE authority_audit (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL, session_id TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.SetMaxInMemory(1)
	s.AttachDB(db)
	for i := 1; i <= 3; i++ {
		if _, err := s.Ingest([]Event{exportEvent(i)}); err != nil {
			t.Fatal(err)
		}
		all, _, err := s.CheckpointSuffix(i - 1)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(all[0])
		if _, err := db.Exec(`INSERT INTO authority_audit(sequence,event_id,payload) VALUES(?,?,?)`, i, all[0].EventID, raw); err != nil {
			t.Fatal(err)
		}
		s.TrimCommitted(i)
	}
	return s, db
}

func exported(t *testing.T, s *Store, after int) string {
	t.Helper()
	events, first, err := s.Export(after)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := WriteExport(&out, events, first, time.Now()); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestExportVerifiesAndCarriesNoPrompt(t *testing.T) {
	s, _ := databaseStore(t)
	file := exported(t, s, 0)
	if strings.Contains(file, "SECRET") {
		t.Fatal(file)
	}
	m, err := VerifyExport(strings.NewReader(file), "")
	if err != nil || m.Count != 3 || m.FirstSequence != 1 || m.LastSequence != 3 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestExportRefusesWhenOlderEventsCannotBeRead(t *testing.T) {
	s, db := databaseStore(t)
	if _, err := db.Exec(`DELETE FROM authority_audit WHERE sequence = 2`); err != nil {
		t.Fatal(err)
	}
	if events, _, err := s.Export(0); err == nil {
		t.Fatalf("exported %d events", len(events))
	}
}

func TestExportWithoutADatabaseSaysWhereItStarts(t *testing.T) {
	s := NewStore()
	s.SetMaxInMemory(1)
	for i := 1; i <= 3; i++ {
		if _, err := s.Ingest([]Event{exportEvent(i)}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := VerifyExport(strings.NewReader(exported(t, s, 0)), "")
	if err != nil || m.FirstSequence != 3 || m.Count != 1 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestExportAfter(t *testing.T) {
	s, _ := databaseStore(t)
	for after, want := range map[int]int{2: 1, 3: 0, 99: 0} {
		m, err := VerifyExport(strings.NewReader(exported(t, s, after)), "")
		if err != nil || m.Count != want {
			t.Fatalf("after %d: %+v %v", after, m, err)
		}
	}
}

func TestVerifyExportRejects(t *testing.T) {
	s, _ := databaseStore(t)
	file := exported(t, s, 0)
	lines := strings.SplitAfter(strings.TrimSuffix(file, "\n"), "\n")
	for name, bad := range map[string]string{
		"changed command": strings.Replace(file, "git status 2", "git push 2", 1),
		"missing middle":  lines[0] + lines[1] + lines[3],
		"missing end":     lines[0] + lines[1] + lines[2],
		"not an export":   "{}\n",
	} {
		if _, err := VerifyExport(strings.NewReader(bad), ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := VerifyExport(strings.NewReader(file), "0000"); err == nil {
		t.Error("an unknown expected hash was accepted")
	}
}
