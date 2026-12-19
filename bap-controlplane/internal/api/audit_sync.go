package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/syncstate"
)

// Two-way audit sync. A workstation announces what it has not uploaded and is told whether to sweep;
// an administrator can demand a sweep; the workstation reports the outcome. See package syncstate.
//
//	POST /api/v1/audit/sync/hello    workstation: manifest in, directive out
//	POST /api/v1/audit/sync/result   workstation: outcome of a sweep
//	POST /api/v1/admin/sync/request  administrator: {"instance_id": "..."} or {"all": true}
//	GET  /api/v1/admin/sync/status   administrator: every workstation and its sync state

func (s *Server) registerAuditSyncRoutes() {
	if s.auditSync == nil {
		s.auditSync = syncstate.New()
	}
	s.mux.HandleFunc("/api/v1/audit/sync/hello", s.handleSyncHello)
	s.mux.HandleFunc("/api/v1/audit/sync/result", s.handleSyncResult)
	s.mux.HandleFunc("/api/v1/admin/sync/request", s.requireAdminAuth(s.handleSyncRequest))
	s.mux.HandleFunc("/api/v1/admin/sync/status", s.requireAdminViewer(s.handleSyncStatus))
}

func clipText(v string, n int) string {
	v = strings.TrimSpace(v)
	if len(v) > n {
		return v[:n]
	}
	return v
}

func (s *Server) handleSyncHello(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Valid enrolled workstation credential required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var hello helloRequest
	if err := json.NewDecoder(r.Body).Decode(&hello); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	m := hello.Manifest
	if m.Unsent < 0 || m.Unsent > 100_000_000 || m.Refused < 0 || m.Refused > 100_000_000 {
		writeError(w, http.StatusBadRequest, "unsent and refused must be counts")
		return
	}
	m.OldestUnsent, m.TailHash, m.Version = clipText(m.OldestUnsent, 40), clipText(m.TailHash, 128), clipText(m.Version, 40)
	now := time.Now().UTC()
	s.events.add("check_in", claims.InstanceID, "version "+m.Version+" · "+strconv.Itoa(int(m.Unsent))+" events waiting to upload")
	writeJSON(w, http.StatusOK, helloResponse{
		Directive:   s.auditSync.Hello(claims.InstanceID, m, now),
		Attestation: s.attestCheckIn(claims, hello.BinaryHash, now),
	})
}

func (s *Server) handleSyncResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Valid enrolled workstation credential required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var rep syncstate.Report
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	if rep.Sent < 0 || rep.Remaining < 0 || rep.Refused < 0 {
		writeError(w, http.StatusBadRequest, "counts cannot be negative")
		return
	}
	rep.DemandID = clipText(rep.DemandID, 64)
	if len(rep.Errors) > 5 {
		rep.Errors = rep.Errors[:5]
	}
	for i := range rep.Errors {
		rep.Errors[i] = clipText(rep.Errors[i], 300)
	}
	s.auditSync.Report(claims.InstanceID, rep, time.Now().UTC())
	s.events.add("sweep", claims.InstanceID, fmt.Sprintf("sent %d, remaining %d, refused %d", rep.Sent, rep.Remaining, rep.Refused))
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func (s *Server) handleSyncRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		InstanceID string `json:"instance_id"`
		All        bool   `json:"all"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	var targets []string
	switch {
	case req.All:
		seen := map[string]bool{}
		for _, id := range s.auditSync.Instances() {
			seen[id] = true
		}
		if s.registry != nil {
			for _, a := range s.registry.List() {
				seen[a.InstanceID] = true
			}
		}
		for id := range seen {
			targets = append(targets, id)
		}
	case strings.TrimSpace(req.InstanceID) != "":
		targets = []string{strings.TrimSpace(req.InstanceID)}
	default:
		writeError(w, http.StatusBadRequest, "instance_id or all is required")
		return
	}
	now := time.Now().UTC()
	n := s.auditSync.Request(targets, "administrator", now)
	s.events.add("admin", clipText(req.InstanceID, 80), "audit sweep requested from "+strconv.Itoa(n)+" workstation(s)")
	if s.auditStore != nil {
		who := "all " + strconv.Itoa(n) + " known workstation(s)"
		if !req.All {
			who = "workstation " + clipText(req.InstanceID, 80)
		}
		_, _ = s.auditStore.Ingest([]audit.Event{{EventID: "sync-request-" + now.Format("20060102T150405.000000000"), Source: "controlplane-sync",
			Executable: "audit.sync.request", Decision: "queued", FullCommand: "Administrator requested an audit sweep from " + who, Timestamp: now.Format(time.RFC3339Nano)}})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "queued", "workstations": n,
		"message": "Each workstation is asked at its next check-in and reports back; a stopped daemon answers when it next connects"})
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"workstations":        s.auditSync.Snapshot(time.Now().UTC()),
		"stale_after_seconds": int(s.auditSync.StaleAfter.Seconds()),
		"note":                "Held only in memory: after a control-plane restart this fills in again as workstations check in.",
	})
}
