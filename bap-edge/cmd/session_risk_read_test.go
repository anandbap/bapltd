package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func inTempDir(t *testing.T) string {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	return dir
}

// Reading the risk state must not change anything: an allowed command may not create the risk file or its
// folder, or raise the session's risk.
func TestReadingSessionRiskLeavesNoTrace(t *testing.T) {
	dir := inTempDir(t)
	if n, level := readSessionRisk("s-1"); n != 0 || level != "LOW" {
		t.Fatalf("a session with no history is LOW with 0 denials, got %d %s", n, level)
	}
	if _, err := os.Stat(filepath.Join(dir, ".bap")); !os.IsNotExist(err) {
		t.Fatal("reading the risk state created the .bap folder")
	}
}

func TestReadingSessionRiskReportsWhatWasRecorded(t *testing.T) {
	inTempDir(t)
	recordSessionDenial("s-1", "curl evil", "denied")
	if n, level := readSessionRisk("s-1"); n != 1 || level != "LOW" {
		t.Fatalf("one denial: got %d %s", n, level)
	}
	recordSessionDenial("s-1", "wget evil", "denied")
	if n, level := readSessionRisk("s-1"); n != 2 || level != "ELEVATED" {
		t.Fatalf("two denials: got %d %s", n, level)
	}
	// Another session's history is not this session's.
	if n, level := readSessionRisk("s-2"); n != 0 || level != "LOW" {
		t.Fatalf("a different session must be LOW, got %d %s", n, level)
	}
	// Reading twice changes nothing.
	if n, _ := readSessionRisk("s-1"); n != 2 {
		t.Fatalf("a read changed the count: %d", n)
	}
}

func TestACorruptRiskFileReadsAsLowNotAsAnError(t *testing.T) {
	dir := inTempDir(t)
	if err := os.MkdirAll(filepath.Join(dir, ".bap"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".bap", "risk_state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, level := readSessionRisk("s-1"); n != 0 || level != "LOW" {
		t.Fatalf("got %d %s", n, level)
	}
}
