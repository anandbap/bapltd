package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
)

// Prompts and replies are for administrators. A signed-in viewer sees only their own, so their
// answers are filtered here, in one place, whichever route built them.
const hiddenPrompt = "[Protected: Admin Authentication Required]"

// viewerEmail names the signed-in viewer behind a request that carries no administrator credential.
func (s *Server) viewerEmail(r *http.Request) (string, bool) {
	who, ok := s.signedIn(r)
	if !ok || who.Role != roleViewer || adminCredential(r) != "" || (s.adminToken != "" && telemetryViewerCredential(r) == s.adminToken) {
		return "", false
	}
	return who.Email, true
}

// onlyOwnPrompts hides prompt text in every object that does not belong to email. An object that
// names no owner belongs to whoever owns the one around it, and to nobody at the top.
func onlyOwnPrompts(node any, email string, own bool) {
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
			case "user_prompt", "prompt_summary", "agent_response", "prompt_hash", "text", "goal_description", "declared_goal":
				if !own && item != "" && item != nil {
					v[key] = hiddenPrompt
				}
			default:
				onlyOwnPrompts(item, email, own)
			}
		}
	case []any:
		for _, item := range v {
			onlyOwnPrompts(item, email, own)
		}
	}
}

// filterPrompts returns the JSON with others' prompts hidden, and false if it cannot be read.
func filterPrompts(body []byte, email string) ([]byte, bool) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // large numbers stay as they are
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	onlyOwnPrompts(value, email, false)
	out, err := json.Marshal(value)
	return out, err == nil
}

// serveFiltered is serveDurably with others' prompts hidden from a viewer. The activity stream does
// not end, so it filters each event itself.
func (s *Server) serveFiltered(w http.ResponseWriter, r *http.Request) {
	email, viewer := s.viewerEmail(r)
	if !viewer || r.URL.Path == "/api/activity/stream" || r.URL.Path == "/api/v1/activity/stream" {
		s.serveDurably(w, r)
		return
	}
	recorded := httptest.NewRecorder()
	s.serveDurably(recorded, r)
	body := recorded.Body.Bytes()
	for key, values := range recorded.Header() {
		w.Header()[key] = values
	}
	// Whatever an API answer calls itself, it goes out only once it has been read and filtered.
	if len(body) > 0 && (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(recorded.Header().Get("Content-Type"), "application/json")) {
		filtered, ok := filterPrompts(body, email)
		if !ok {
			writeError(w, http.StatusForbidden, "This export is for administrators")
			return
		}
		body = filtered
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(recorded.Code)
	_, _ = w.Write(body)
}
