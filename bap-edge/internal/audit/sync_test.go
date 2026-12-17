package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func isolateSync(t *testing.T) string {
	t.Helper()
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}
	return filepath.Join(t.TempDir(), "audit.jsonl")
}

func seedEntries(t *testing.T, path string, n int) time.Time {
	t.Helper()
	oldest := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := 0; i < n; i++ {
		e := AuditEntry{EventID: "sync-" + string(rune('a'+i)), SessionID: "sync-session", FullCommand: "git status", Decision: "allow", Timestamp: oldest.Add(time.Duration(i) * time.Minute)}
		if err := Log(&e, path); err != nil {
			t.Fatal(err)
		}
	}
	return oldest
}

func TestManifestDescribesWhatIsUnsent(t *testing.T) {
	path := isolateSync(t)
	oldest := seedEntries(t, path, 3)
	m, err := BuildManifest(path, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if m.Unsent != 3 || m.Version != "1.2.3" || m.TailHash == "" || m.OldestUnsent != oldest.Format(time.RFC3339) {
		t.Errorf("%+v", m)
	}
}

func TestCheckInSweepAndReport(t *testing.T) {
	path := isolateSync(t)
	seedEntries(t, path, 3)
	var mu sync.Mutex
	var hello Manifest
	var result SweepReport
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/audit/sync/hello":
			_ = json.NewDecoder(r.Body).Decode(&hello)
			_, _ = w.Write([]byte(`{"action":"sweep","reason":"admin_request","demand_id":"req-1"}`))
		case "/api/v1/audit/ingest":
			_, _ = w.Write([]byte(`{"durable":true,"chain_valid":true,"status":"acknowledged","ingested":3}`))
		case "/api/v1/audit/sync/result":
			_ = json.NewDecoder(r.Body).Decode(&result)
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	d, err := CheckIn(server.URL, path, "9.9.9")
	if err != nil || d.Action != ActionSweep || d.DemandID != "req-1" || d.Reason != "admin_request" {
		t.Fatalf("directive: %+v %v", d, err)
	}
	if hello.Unsent != 3 || hello.Version != "9.9.9" {
		t.Errorf("the control plane was told %+v", hello)
	}
	rep := Sweep(server.URL, path, d)
	if rep.DemandID != "req-1" || rep.Sent != 3 || rep.Remaining != 0 || len(rep.Errors) != 0 {
		t.Fatalf("sweep: %+v", rep)
	}
	if err := ReportSweep(server.URL, rep); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if result.DemandID != "req-1" || result.Sent != 3 {
		t.Errorf("the control plane was told %+v", result)
	}
}

func TestSweepSaysWhatIsLeftWhenTheControlPlaneRefuses(t *testing.T) {
	path := isolateSync(t)
	seedEntries(t, path, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer server.Close()
	rep := Sweep(server.URL, path, Directive{Action: ActionSweep, DemandID: "auto-1"})
	if rep.Sent != 0 || rep.Remaining != 2 || rep.Refused != 2 || len(rep.Errors) == 0 {
		t.Fatalf("held-back evidence must be counted and reported, not hidden: %+v", rep)
	}
	if m, _ := BuildManifest(path, ""); m.Refused != 2 {
		t.Errorf("the next check-in must say how many were refused: %+v", m)
	}
}

func TestAnOlderControlPlaneDoesNotBreakTheWorkstation(t *testing.T) {
	path := isolateSync(t)
	seedEntries(t, path, 1)
	server := httptest.NewServer(http.NotFoundHandler()) // no sync endpoint
	defer server.Close()
	d, err := CheckIn(server.URL, path, "")
	if err == nil || d.Action != ActionNone {
		t.Fatalf("an older control plane must read as 'nothing to do' with an error to log: %+v %v", d, err)
	}
}
