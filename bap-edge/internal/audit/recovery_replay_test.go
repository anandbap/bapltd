package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryReplayBoundsLargeArchiveToRecentTail(t *testing.T) {
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}
	prevBound := maxRecoveryReplayBytes
	maxRecoveryReplayBytes = 600
	t.Cleanup(func() { maxRecoveryReplayBytes = prevBound })

	var replayedIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-BAP-Server-Epoch", "epoch-new")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		var batch []AuditEntry
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, e := range batch {
			replayedIDs = append(replayedIDs, e.EventID)
		}
		_ = json.NewEncoder(w).Encode(HandshakeAck{
			Durable:     true,
			ServerEpoch: "epoch-new",
			Ingested:    len(batch),
			ChainValid:  true,
			Status:      "acknowledged",
		})
	}))
	defer server.Close()

	// Seed server epoch in httptransport cache.
	resp, err := batchHTTPClient.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	var entries []AuditEntry
	for i := 0; i < 15; i++ {
		entries = append(entries, AuditEntry{
			EventID:   fmt.Sprintf("ev-%02d", i),
			SessionID: "sess-tail",
			Timestamp: time.Now().UTC(),
			Decision:  "allow",
		})
	}
	if err := archiveAcknowledged(server.URL, logPath, entries, "epoch-old"); err != nil {
		t.Fatal(err)
	}

	n, err := replayRecoveryArchive(server.URL, logPath)
	if err != nil {
		t.Fatalf("replayRecoveryArchive failed: %v", err)
	}
	if n == 0 || n >= len(entries) {
		t.Fatalf("expected bounded tail replay (0 < n < %d), got n=%d (%v)", len(entries), n, replayedIDs)
	}
	if replayedIDs[len(replayedIDs)-1] != "ev-14" {
		t.Fatalf("expected newest event ev-14 to be replayed, got %v", replayedIDs)
	}
}

func TestRecoveryReplayIsolatesSessionsAndSkips403(t *testing.T) {
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}

	var accepted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-BAP-Server-Epoch", "epoch-2")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		var batch []AuditEntry
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, e := range batch {
			if e.SessionID == "foreign-sess" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		for _, e := range batch {
			accepted = append(accepted, e.EventID)
		}
		_ = json.NewEncoder(w).Encode(HandshakeAck{
			Durable:     true,
			ServerEpoch: "epoch-2",
			Ingested:    len(batch),
			ChainValid:  true,
			Status:      "acknowledged",
		})
	}))
	defer server.Close()

	resp, err := batchHTTPClient.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	entries := []AuditEntry{
		{EventID: "ev-foreign", SessionID: "foreign-sess", Timestamp: time.Now().UTC(), Decision: "allow"},
		{EventID: "ev-mine", SessionID: "my-sess", Timestamp: time.Now().UTC(), Decision: "allow"},
	}
	if err := archiveAcknowledged(server.URL, logPath, entries, "epoch-1"); err != nil {
		t.Fatal(err)
	}

	n, err := replayRecoveryArchive(server.URL, logPath)
	if err != nil {
		t.Fatalf("expected 403 session to be skipped without error, got %v", err)
	}
	if n != 1 || len(accepted) != 1 || accepted[0] != "ev-mine" {
		t.Fatalf("expected ev-mine accepted, got n=%d accepted=%v", n, accepted)
	}

	// Second call must advance past both records and replay 0.
	n2, err := replayRecoveryArchive(server.URL, logPath)
	if err != nil || n2 != 0 {
		t.Fatalf("expected cursor to have advanced past 403 record, got n=%d err=%v", n2, err)
	}
}
