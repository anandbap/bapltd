package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
)

// Prompts and replies are hidden from every API answer, whoever asks, and read through the recorded
// reveal route (prompt_reveal.go). A signed-in person still sees their own. Answers are filtered
// here, in one place, whichever route built them.
const hiddenPrompt = "[Protected: reveal to read]"

// viewerEmail names the signed-in viewer behind a request that carries no administrator credential.
func (s *Server) viewerEmail(r *http.Request) (string, bool) {
	who, ok := s.signedIn(r)
	if !ok || who.Role != roleViewer || adminCredential(r) != "" || (s.adminToken != "" && telemetryViewerCredential(r) == s.adminToken) {
		return "", false
	}
	return who.Email, true
}

// ownPromptsEmail is whose prompts the request may read unrecorded: the signed-in person's own.
func (s *Server) ownPromptsEmail(r *http.Request) string {
	if adminCredential(r) != "" {
		return ""
	}
	who, _ := s.signedIn(r)
	return who.Email
}

// keepsPrompts marks the answers that are not filtered: the recorded reveal, the audit export,
// and a workstation reading what it sent itself.
func (s *Server) keepsPrompts(r *http.Request) bool {
	switch r.URL.Path {
	case revealPath, auditExportPath: // the export holds no prompt text, and is JSON lines
		return true
	}
	// Only when the workstation is who the request is: an administrator who sends a laptop's
	// credential beside their own is still an administrator.
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || s.isAdminViewer(r) {
		return false
	}
	_, workstation := s.presentsWorkstationCredential(r)
	return workstation
}

// onlyOwnPrompts hides prompt text in every object that does not belong to email, and reports
// whether it hid anything. An object that names no owner belongs to whoever owns the one around
// it, and to nobody at the top.
func onlyOwnPrompts(node any, email string, own bool) (hidden bool) {
	switch v := node.(type) {
	case map[string]any:
		for _, key := range []string{"user_email", "user", "user_id"} {
			if owner, ok := v[key].(string); ok && strings.Contains(owner, "@") {
				own = email != "" && strings.EqualFold(owner, email)
				break
			}
		}
		for key, item := range v {
			switch key {
			case "user_prompt", "prompt_summary", "agent_response", "prompt_hash", "text", "prompt", "mission", "goal_description", "declared_goal":
				if !own && item != "" && item != nil {
					v[key], hidden = hiddenPrompt, true
				}
			default:
				hidden = onlyOwnPrompts(item, email, own) || hidden
			}
		}
	case []any:
		for _, item := range v {
			hidden = onlyOwnPrompts(item, email, own) || hidden
		}
	}
	return hidden
}

// filterPrompts returns the JSON with others' prompts hidden, and false if it cannot be read.
// An answer with nothing to hide is returned byte for byte, so signed documents stay intact.
func filterPrompts(body []byte, email string) ([]byte, bool) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // large numbers stay as they are
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false // more than one document: only the first was read
	}
	if !onlyOwnPrompts(value, email, false) {
		return body, true
	}
	out, err := json.Marshal(value)
	return out, err == nil
}

// serveFiltered is serveDurably with prompts hidden. The activity stream does not end, so it
// filters each event itself.
func (s *Server) serveFiltered(w http.ResponseWriter, r *http.Request) {
	_, viewer := s.viewerEmail(r)
	api := strings.HasPrefix(r.URL.Path, "/api/")
	stream := r.URL.Path == "/api/activity/stream" || r.URL.Path == "/api/v1/activity/stream"
	// The reveal checks and records its reader itself, whatever their role.
	if stream || r.URL.Path == revealPath || !viewer && (!api || s.keepsPrompts(r)) {
		s.serveDurably(w, r)
		return
	}
	email := s.ownPromptsEmail(r)
	recorded := httptest.NewRecorder()
	s.serveDurably(recorded, r)
	body := recorded.Body.Bytes()
	for key, values := range recorded.Header() {
		w.Header()[key] = values
	}
	// Whatever an API answer calls itself, it goes out only once it has been read and filtered.
	// A viewer gets nothing that cannot be read; others get plain text such as health answers.
	if len(body) > 0 && (api || strings.HasPrefix(recorded.Header().Get("Content-Type"), "application/json")) {
		filtered, ok := filterPrompts(body, email)
		switch {
		case ok:
			body = filtered
			w.Header().Del("Content-Length")
		case viewer:
			writeError(w, http.StatusForbidden, "This export is for administrators")
			return
		}
	}
	w.WriteHeader(recorded.Code)
	_, _ = w.Write(body)
}
