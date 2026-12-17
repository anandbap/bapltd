package cmd

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"bap-edge/internal/audit"
)

func TestAuditSyncStepCarriesOutEachDemandOnce(t *testing.T) {
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, id := range []string{"a", "b"} {
		e := audit.AuditEntry{EventID: "sync-step-" + id, SessionID: "sync-step", FullCommand: "git status", Decision: "allow", Timestamp: time.Now().UTC()}
		if err := audit.Log(&e, path); err != nil {
			t.Fatal(err)
		}
	}
	var reports, sweeps int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/audit/sync/hello":
			atomic.AddInt32(&sweeps, 1)
			_, _ = w.Write([]byte(`{"action":"sweep","reason":"admin_request","demand_id":"req-7"}`))
		case "/api/v1/audit/ingest":
			_, _ = w.Write([]byte(`{"durable":true,"chain_valid":true,"status":"acknowledged","ingested":2}`))
		case "/api/v1/audit/sync/result":
			atomic.AddInt32(&reports, 1)
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		}
	}))
	defer server.Close()

	handled := ""
	rep := auditSyncStep(server.URL, path, "test", &handled)
	if rep == nil || rep.Sent != 2 || rep.DemandID != "req-7" || handled != "req-7" || atomic.LoadInt32(&reports) != 1 {
		t.Fatalf("first check-in must sweep and report: %+v handled=%q reports=%d", rep, handled, reports)
	}
	// The control plane repeats a demand until it hears the report; the workstation must not redo it.
	if again := auditSyncStep(server.URL, path, "test", &handled); again != nil || atomic.LoadInt32(&reports) != 1 {
		t.Fatalf("a demand already reported must not be repeated: %+v reports=%d", again, reports)
	}
}

func TestAuditSyncStepStaysQuietWhenNothingIsAsked(t *testing.T) {
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"action":"none"}`))
	}))
	defer server.Close()
	handled := ""
	if rep := auditSyncStep(server.URL, filepath.Join(t.TempDir(), "audit.jsonl"), "test", &handled); rep != nil {
		t.Fatalf("%+v", rep)
	}
}
