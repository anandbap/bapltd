package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/sessionhistory"
)

// handleHistoryReview is the console's fleet-wide equivalent of `bapedge history --review`: what flowed
// through BAP across every session, how each allowed action was authorised and by whom, and what BAP
// may have missed. Administrators only: it spans sessions and workstations, and no workstation may
// enumerate others' activity.
//
//	GET /api/v1/admin/history/review?since=24h&limit=20000
//
// since accepts a Go duration or Nd (7d); default 24h. limit caps how many of the newest events are read.
func (s *Server) handleHistoryReview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Audit store unavailable")
		return
	}
	since, err := parseReviewSince(r.URL.Query().Get("since"), time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	limit := 20000
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 1 || n > 200000 {
			writeError(w, http.StatusBadRequest, "limit must be 1 to 200000")
			return
		}
		limit = n
	}
	events := s.auditStore.List(limit)
	writeJSON(w, http.StatusOK, buildHistoryReview(events, since, limit))
}

// reviewResponse is the report plus how much of the ledger it covers, so a window cut short by the
// limit is never mistaken for the whole record.
type reviewResponse struct {
	*sessionhistory.Report
	EventsRead int  `json:"events_read"`
	Truncated  bool `json:"truncated"`
}

func buildHistoryReview(events []audit.Event, since time.Time, limit int) reviewResponse {
	rows := make([]sessionhistory.Row, 0, len(events))
	for _, ev := range events {
		ts, _ := time.Parse(time.RFC3339Nano, ev.Timestamp)
		rows = append(rows, sessionhistory.Row{
			EventID: ev.EventID, SessionID: ev.SessionID, Source: ev.Source, Layer: ev.ReportingLayer,
			Executable: ev.Executable, FullCommand: ev.FullCommand, Decision: ev.Decision,
			PolicyDecision: ev.PolicyDecision, Approval: ev.Approval, ApprovalDetail: ev.ApprovalDetail,
			GrantID: ev.GrantID, Reason: ev.Reason, Concept: ev.ZSPConcept, Action: ev.CanonicalAction,
			Resource: ev.CanonicalResource, UserPrompt: ev.UserPrompt, PromptHash: ev.PromptHash,
			UserEmail: ev.UserEmail, PromptCaptured: ev.PromptCaptured || ev.UserPrompt != "",
			Time: ts, ExitCode: ev.ExitCode, Narrowed: ev.NarrowingApplied,
		})
	}
	rep := sessionhistory.Review(rows, sessionhistory.ReviewOptions{Since: since})
	resp := reviewResponse{Report: rep, EventsRead: len(events), Truncated: len(events) >= limit}
	if resp.Truncated {
		rep.Limits = append(rep.Limits, "Only the newest "+strconv.Itoa(len(events))+" events were read; older events in this window are not in this report. Raise limit to read more.")
	}
	return resp
}

// parseReviewSince reads "24h", "90m" or "7d". Empty means 24h.
func parseReviewSince(v string, now time.Time) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return now.Add(-24 * time.Hour), nil
	}
	if strings.HasSuffix(v, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err != nil || n < 1 || n > 365 {
			return time.Time{}, errBadSince
		}
		return now.Add(-time.Duration(n) * 24 * time.Hour), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return time.Time{}, errBadSince
	}
	return now.Add(-d), nil
}

type reviewError string

func (e reviewError) Error() string { return string(e) }

const errBadSince = reviewError("since must be a duration such as 24h or 90m, or days such as 7d")
