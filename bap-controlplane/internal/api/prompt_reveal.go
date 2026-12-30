package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
)

const revealPath = "/api/v1/prompts/reveal"

// mayRevealPrompts names who is asking and whether they may read prompts. With BAP_PROMPT_READERS
// set, only those signed-in people may; otherwise any administrator. who is "" when the request
// carries no identity at all.
func (s *Server) mayRevealPrompts(r *http.Request) (who string, ok bool) {
	if !s.allowRemoteAdmin && !isLoopbackAddress(r.RemoteAddr) {
		return "", false
	}
	admin := false
	if adminCredential(r) != "" {
		if s.isAdminCaller(r) {
			who, admin = "admin token", true
		}
	} else if person, signed := s.signedIn(r); signed && (person.Role == roleAdmin || person.Role == roleViewer) {
		who, admin = person.Email, person.Role == roleAdmin
	}
	readers := strings.TrimSpace(os.Getenv("BAP_PROMPT_READERS"))
	if readers == "" {
		return who, admin
	}
	for _, reader := range strings.Split(readers, ",") {
		if who != "" && strings.EqualFold(strings.TrimSpace(reader), who) {
			return who, true
		}
	}
	return who, false
}

// recordReveal writes who asked to read prompts. It never holds any prompt text.
func (s *Server) recordReveal(who, sessionID, what, decision string) error {
	if s.auditStore == nil {
		return errors.New("audit store unavailable")
	}
	_, err := s.auditStore.Ingest([]audit.Event{{
		Source: "controlplane-admin", Executable: "prompt.reveal", UserEmail: who, SessionID: sessionID,
		Decision: decision, FullCommand: what, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}})
	return err
}

// allowPromptRead records the attempt and answers the request itself when it may not go on.
func (s *Server) allowPromptRead(w http.ResponseWriter, r *http.Request, sessionID, what string) bool {
	who, ok := s.mayRevealPrompts(r)
	if who == "" {
		writeError(w, http.StatusUnauthorized, "Sign in to read prompts")
		return false
	}
	decision := "allowed"
	if !ok {
		decision = "DENY"
	}
	// Nothing is shown unless the reading is on the record.
	if err := s.recordReveal(who, sessionID, what, decision); err != nil {
		writeError(w, http.StatusServiceUnavailable, "The audit log is unavailable, so prompts cannot be shown")
		return false
	}
	if !ok {
		writeError(w, http.StatusForbidden, "You are not allowed to read prompts")
	}
	return ok
}

// requirePromptReader guards the evidence exports, which carry prompts as they were stored.
func (s *Server) requirePromptReader(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.allowPromptRead(w, r, "", "export "+r.URL.Path) {
			next(w, r)
		}
	}
}

func (s *Server) handleRevealPrompts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil || req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	if !s.allowPromptRead(w, r, req.SessionID, "reveal prompts of session "+bounded(req.SessionID)) {
		return
	}
	type item struct {
		Timestamp string `json:"timestamp"`
		Kind      string `json:"kind"` // prompt | response
		Text      string `json:"text"`
	}
	items := []item{}
	for _, ev := range session.CanonicalPromptEvents(s.auditStore.ListBySession(req.SessionID)) {
		switch {
		case ev.FullCommand == "USER_PROMPT_SUBMITTED" && ev.UserPrompt != "":
			items = append(items, item{ev.Timestamp, "prompt", ev.UserPrompt})
		case ev.FullCommand == "AGENT_RESPONSE" && ev.AgentResponse != "":
			items = append(items, item{ev.Timestamp, "response", ev.AgentResponse})
		}
	}
	// A prompt given when the session started is on its record, and may have no event.
	if s.sessionStore != nil {
		if run, err := s.sessionStore.Get(req.SessionID); err == nil && run != nil && run.UserPrompt != "" &&
			!slices.ContainsFunc(items, func(i item) bool { return i.Text == run.UserPrompt }) {
			items = append([]item{{run.StartedAt.UTC().Format(time.RFC3339Nano), "prompt", run.UserPrompt}}, items...)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
