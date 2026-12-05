package cmd

import (
	"bap-edge/internal/audit"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/state"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type reportingTransport func(*http.Request) (*http.Response, error)

func (f reportingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCompletedExecQueuesDurablyWithoutWaitingForNetwork(t *testing.T) {
	state.ResetForTesting()
	defer state.ResetForTesting()
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	var calls atomic.Int32
	httptransport.MockTransport = reportingTransport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		time.Sleep(time.Second)
		return nil, http.ErrHandlerTimeout
	})
	t.Cleanup(func() { httptransport.MockTransport = nil })
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	entry := audit.AuditEntry{EventID: "queued-execution", FullCommand: "git status", Decision: "allow"}
	if err := audit.Log(&entry, path); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	status := finishAuditDelivery(entry, "http://slow-fixture.invalid", path, nil, false)
	if status != "queued_local" || calls.Load() != 0 || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("command waited for reporting: status=%s calls=%d elapsed=%v", status, calls.Load(), time.Since(start))
	}
	entries, err := audit.ReadEntries(path)
	if err != nil || len(entries) != 1 || entries[0].EventID != entry.EventID {
		t.Fatalf("queued evidence missing: %v %v", entries, err)
	}
	valid, count, err := audit.VerifyLocalLog(path)
	if err != nil || !valid || count != 1 {
		t.Fatalf("queued evidence chain invalid: %t %d %v", valid, count, err)
	}
}
