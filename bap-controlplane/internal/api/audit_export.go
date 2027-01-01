package api

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
)

const auditExportPath = "/api/v1/audit/export"

// handleExportAudit downloads the hash-chained log without prompt text. The download is itself on
// the record.
func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "cef" {
		writeError(w, http.StatusBadRequest, "format must be jsonl or cef")
		return
	}
	after := 0
	if raw := r.URL.Query().Get("after"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "after must be a sequence number")
			return
		}
		after = n
	}
	if s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "The audit log is unavailable")
		return
	}
	events, first, err := s.auditStore.Export(after)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The audit log cannot be read in full, so nothing was exported: "+err.Error())
		return
	}

	var out bytes.Buffer
	contentType := "application/x-ndjson"
	if format == "cef" {
		contentType = "text/plain; charset=utf-8"
		for _, ev := range events {
			out.WriteString(audit.FormatCEF(audit.CEFFromEvent(ev)) + "\n")
		}
	} else if err := audit.WriteExport(&out, events, first, time.Now()); err != nil {
		writeError(w, http.StatusInternalServerError, "The export could not be written")
		return
	}

	who, _ := s.mayRevealPrompts(r)
	if _, err := s.auditStore.Ingest([]audit.Event{{
		Source: "controlplane-admin", Executable: "audit.export", UserEmail: strings.TrimSpace(who), Decision: "allowed",
		FullCommand: fmt.Sprintf("export audit log as %s from sequence %d", format, first),
		Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
	}}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "The export could not be recorded, so nothing was sent")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="bap-audit-%d-%d.%s"`, first, first+len(events)-1, format))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out.Bytes())
}
