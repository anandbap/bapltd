package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/syncstate"
)

func syncDirective(t *testing.T, s *Server, headers map[string]string, m syncstate.Manifest) syncstate.Directive {
	t.Helper()
	w := call(s, http.MethodPost, "/api/v1/audit/sync/hello", m, headers)
	if w.Code != 200 {
		t.Fatalf("hello: %d %s", w.Code, w.Body.String())
	}
	var d syncstate.Directive
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAuditSyncIsForEnrolledWorkstationsAndAdministratorsOnly(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/audit/sync/hello"}, {http.MethodPost, "/api/v1/audit/sync/result"},
		{http.MethodPost, "/api/v1/admin/sync/request"}, {http.MethodGet, "/api/v1/admin/sync/status"},
	} {
		if w := call(s, c.method, c.path, map[string]any{"all": true}, nil); w.Code != 401 && w.Code != 403 {
			t.Errorf("%s %s without a credential: %d", c.method, c.path, w.Code)
		}
	}
	// A workstation must not be able to demand another workstation's sweep, or read the fleet's state.
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	if w := call(s, http.MethodPost, "/api/v1/admin/sync/request", map[string]any{"all": true}, mine); w.Code != 401 && w.Code != 403 {
		t.Errorf("a workstation made an administrator request: %d", w.Code)
	}
	if w := call(s, http.MethodGet, "/api/v1/admin/sync/status", nil, mine); w.Code != 401 && w.Code != 403 {
		t.Errorf("a workstation read the fleet sync status: %d", w.Code)
	}
}

func TestAuditSyncBacklogDemandAndReport(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	admin := map[string]string{"X-BAP-Admin-Token": "admin-secret-test"}

	// Nothing unsent: nothing to do.
	if d := syncDirective(t, s, mine, syncstate.Manifest{}); d.Action != syncstate.ActionNone {
		t.Fatalf("%+v", d)
	}
	// Holds events the control plane never saw: sweep.
	d := syncDirective(t, s, mine, syncstate.Manifest{Unsent: 40, OldestUnsent: "2026-12-17T08:00:00Z", Version: "1.15.10"})
	if d.Action != syncstate.ActionSweep || d.Reason != syncstate.ReasonBacklog {
		t.Fatalf("a backlog from a silent workstation must be swept: %+v", d)
	}
	// Events then arrive over the normal ingest: a later check-in is quiet.
	w := call(s, http.MethodPost, "/api/v1/audit/ingest", []audit.Event{{EventID: "e-1", SessionID: "s-1", Source: "claude-code", Executable: "git", Decision: "allow",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}}, mine)
	if w.Code != 200 {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	if d := syncDirective(t, s, mine, syncstate.Manifest{Unsent: 39}); d.Action != syncstate.ActionNone {
		t.Fatalf("events are arriving, no sweep is needed: %+v", d)
	}

	// The administrator demands one.
	if w := call(s, http.MethodPost, "/api/v1/admin/sync/request", map[string]any{"all": true}, admin); w.Code != http.StatusAccepted {
		t.Fatalf("request: %d %s", w.Code, w.Body.String())
	}
	d = syncDirective(t, s, mine, syncstate.Manifest{Unsent: 39})
	if d.Action != syncstate.ActionSweep || d.Reason != syncstate.ReasonAdmin || d.DemandID == "" {
		t.Fatalf("%+v", d)
	}
	if w := call(s, http.MethodPost, "/api/v1/audit/sync/result", syncstate.Report{DemandID: d.DemandID, Sent: 39, Remaining: 0}, mine); w.Code != 200 {
		t.Fatalf("result: %d %s", w.Code, w.Body.String())
	}
	if d := syncDirective(t, s, mine, syncstate.Manifest{}); d.Action != syncstate.ActionNone {
		t.Fatalf("a reported demand must clear: %+v", d)
	}

	// The console sees the workstation, what was demanded, and what came back.
	st := call(s, http.MethodGet, "/api/v1/admin/sync/status", nil, admin)
	var body struct {
		Workstations []syncstate.Row `json:"workstations"`
	}
	if st.Code != 200 || json.Unmarshal(st.Body.Bytes(), &body) != nil || len(body.Workstations) == 0 {
		t.Fatalf("status: %d %s", st.Code, st.Body.String())
	}
	row := body.Workstations[0]
	if row.LastSweepSent != 39 || row.LastSweepWhy != "requested" || row.Status != "in_sync" {
		t.Errorf("%+v", row)
	}
}

func TestAuditSyncRefusesNonsenseCounts(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	if w := call(s, http.MethodPost, "/api/v1/audit/sync/hello", map[string]any{"unsent": -1}, mine); w.Code != 400 {
		t.Errorf("negative unsent: %d", w.Code)
	}
	if w := call(s, http.MethodPost, "/api/v1/audit/sync/result", map[string]any{"sent": -5}, mine); w.Code != 400 {
		t.Errorf("negative sent: %d", w.Code)
	}
	admin := map[string]string{"X-BAP-Admin-Token": "admin-secret-test"}
	if w := call(s, http.MethodPost, "/api/v1/admin/sync/request", map[string]any{}, admin); w.Code != 400 {
		t.Errorf("a request naming nobody: %d", w.Code)
	}
}
