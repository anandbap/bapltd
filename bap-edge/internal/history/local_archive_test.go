package history

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalHistoryIncludesRecoveryArchives(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	archivePath := logPath + ".recovery-deadbeef.jsonl"
	line := `{"epoch":"e1","entry":{"event_id":"ev-1","session_id":"sess-archived-1","source":"claude-code","timestamp":"2026-12-18T02:13:25Z","executable":"git","full_command":"git status","decision":"allow"}}` + "\n"
	if err := os.WriteFile(archivePath, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}

	list, err := ListLocal(logPath, 10)
	if err != nil {
		t.Fatalf("ListLocal failed: %v", err)
	}
	if len(list) != 1 || list[0].SessionID != "sess-archived-1" {
		t.Fatalf("expected archived session in ListLocal, got %+v", list)
	}

	tl, err := BuildLocal(LocalSources{AuditLog: logPath}, "sess-archived-1", Options{ShowText: true})
	if err != nil {
		t.Fatalf("BuildLocal failed: %v", err)
	}
	if len(tl.Entries) != 1 || tl.Entries[0].EventID != "ev-1" {
		t.Fatalf("expected archived entry in BuildLocal, got %+v", tl.Entries)
	}
}
