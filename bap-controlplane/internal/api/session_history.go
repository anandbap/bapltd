package api

import (
	"strconv"
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
	"bap-controlplane/internal/sessionhistory"
)

// handleSessionHistory returns the complete, replayable timeline of one session: every prompt,
// action, what policy wanted, what BAP did (allowed, held, blocked, approved and by whom), the
// grants issued, and summary counts.
//
// Who may read it:
//   - the administrator reads any session, prompt text included;
//   - an enrolled workstation reads only a session it owns, by supplying that session id. There is
//     no listing, and a session that is not theirs is indistinguishable from one that does not
//     exist. Prompt and reply text is never returned to a workstation: the administrator unlocks it.
func (s *Server) handleSessionHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	claims, ok := s.sessionReader(w, r)
	if !ok {
		return
	}
	admin := claims == nil
	if !admin && !s.ownsSession(claims, id) {
		writeError(w, http.StatusNotFound, "No such session")
		return
	}
	if s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Audit store unavailable")
		return
	}
	events := session.CanonicalPromptEvents(s.auditStore.ListBySession(id))
	var sess *session.Session
	if s.sessionStore != nil {
		sess, _ = s.sessionStore.Get(id)
	}
	if len(events) == 0 && sess == nil {
		writeError(w, http.StatusNotFound, "No such session")
		return
	}
	t := buildSessionHistory(id, events, sess, s.sessionGrantEntries(id), admin)
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) sessionGrantEntries(id string) []sessionhistory.Entry {
	if s.sessionStore == nil {
		return nil
	}
	grants, err := s.sessionStore.ListZSPGrants(id, 200)
	if err != nil {
		return nil
	}
	var out []sessionhistory.Entry
	for _, g := range grants {
		how := g.DelegationType
		if how == "" {
			how = "automatic"
		}
		out = append(out, sessionhistory.Entry{
			Time: g.IssuedAt.UTC().Format(time.RFC3339Nano), Kind: "grant", Layer: "zsp",
			Attempted: "grant issued: " + strings.Join(g.AllowedActions, ", ") + " (" + how + ", " +
				strconv.Itoa(g.MaxUses) + " use(s))",
			Outcome: sessionhistory.OutcomeObserved, GrantID: g.GrantID, EventID: "grant-" + g.GrantID,
		})
	}
	return out
}


// buildSessionHistory is the pure assembly, separated so it is tested without a server.
func buildSessionHistory(id string, events []audit.Event, sess *session.Session, extra []sessionhistory.Entry, admin bool) *sessionhistory.Timeline {
	rows := make([]sessionhistory.Row, 0, len(events))
	for _, ev := range events {
		ts, _ := time.Parse(time.RFC3339Nano, ev.Timestamp)
		rows = append(rows, sessionhistory.Row{
			EventID: ev.EventID, SessionID: ev.SessionID, Source: ev.Source, Layer: ev.ReportingLayer,
			Executable: ev.Executable, FullCommand: ev.FullCommand, Decision: ev.Decision,
			PolicyDecision: ev.PolicyDecision, Approval: ev.Approval, ApprovalDetail: ev.ApprovalDetail, GrantID: ev.GrantID, Reason: ev.Reason,
			Concept: ev.ZSPConcept, Action: ev.CanonicalAction, Resource: ev.CanonicalResource,
			UserPrompt: ev.UserPrompt, AgentResponse: ev.AgentResponse, PromptHash: ev.PromptHash,
			UserEmail: ev.UserEmail, PromptCaptured: ev.PromptCaptured || ev.UserPrompt != "",
			Time: ts, ExitCode: ev.ExitCode, Narrowed: ev.NarrowingApplied,
			CallerBinary: ev.CallerBinary, CallerHash: ev.CallerHash, ProcessTree: ev.ProcessTree, ErrorMessage: ev.ErrorMessage,
		})
	}
	if sess != nil {
		if !sess.StartedAt.IsZero() {
			extra = append(extra, sessionhistory.Entry{
				Time: sess.StartedAt.UTC().Format(time.RFC3339Nano), Kind: "session", Layer: "controlplane",
				Attempted: "session started", Outcome: sessionhistory.OutcomeObserved, EventID: "session-start-" + id,
			})
		}
		if sess.EndedAt != nil {
			what := "session ended"
			if sess.CloseReason != "" {
				what += ": " + sess.CloseReason
			}
			extra = append(extra, sessionhistory.Entry{
				Time: sess.EndedAt.UTC().Format(time.RFC3339Nano), Kind: "session", Layer: "controlplane",
				Attempted: what, Outcome: sessionhistory.OutcomeObserved, EventID: "session-end-" + id,
			})
		}
	}
	t := sessionhistory.Build(id, rows, extra, sessionhistory.Options{ShowText: admin, Origin: "control-plane"})
	if sess != nil {
		t.Status = sess.Status
		if t.Source == "" {
			t.Source = sess.AppID
		}
		if admin {
			t.User = sess.UserEmail
		} else {
			t.User = ""
		}
		if len(sess.ReportingLayers) > 0 {
			t.Layers = append([]string(nil), sess.ReportingLayers...)
		}
		if !sess.StartedAt.IsZero() {
			t.Started = sess.StartedAt.UTC().Format(time.RFC3339Nano)
		}
		if sess.EndedAt != nil {
			t.Ended = sess.EndedAt.UTC().Format(time.RFC3339Nano)
		} else {
			t.Ended = ""
		}
	}
	if !admin {
		for i := range t.Entries {
			t.Entries[i].Text = ""
		}
	}
	return t
}
