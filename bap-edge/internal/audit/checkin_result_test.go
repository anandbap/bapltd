package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestACheckInRecordsWhatHappenedSoAMissingVerdictCanBeExplained(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	if _, ok := LastCheckIn(log); ok {
		t.Fatal("nothing has been attempted yet")
	}
	saveCheckIn(log, "failed", "sync endpoint returned HTTP 403")
	r, ok := LastCheckIn(log)
	if !ok || r.Outcome != "failed" || !strings.Contains(r.Detail, "403") || r.At == "" {
		t.Fatalf("%+v ok=%v", r, ok)
	}
	// The newest attempt replaces the older one.
	saveCheckIn(log, "answered", "verdict: passed")
	if r, _ := LastCheckIn(log); r.Outcome != "answered" {
		t.Fatalf("%+v", r)
	}
}

func TestACheckInDetailIsBounded(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	saveCheckIn(log, "failed", strings.Repeat("x", 5000))
	if r, _ := LastCheckIn(log); len(r.Detail) != 300 {
		t.Fatalf("detail is %d bytes", len(r.Detail))
	}
}
