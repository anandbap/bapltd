package history

import (
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/audit"
)

func TestScanAuditReadsPlainAndArchivedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	body := `{"event_id":"plain-1","session_id":"s1","decision":"allow","timestamp":"2026-12-17T10:00:00Z"}` + "\n" +
		`{"epoch":"e1","entry":{"event_id":"archived-1","session_id":"s1","decision":"deny","approval":"session","approval_detail":"session-pattern rule=session-ab12","timestamp":"2026-12-17T10:01:00Z"}}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := map[string]audit.AuditEntry{}
	if err := ScanAudit(path, func(a audit.AuditEntry) { got[a.EventID] = a }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["plain-1"].Decision != "allow" {
		t.Fatalf("plain entry lost: %+v", got)
	}
	a := got["archived-1"]
	if a.SessionID != "s1" || a.Decision != "deny" || a.ApprovalDetail != "session-pattern rule=session-ab12" || a.Timestamp.IsZero() {
		t.Errorf("an archived entry must read exactly as it was written: %+v", a)
	}
}
