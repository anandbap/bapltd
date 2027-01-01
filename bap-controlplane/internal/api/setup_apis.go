package api

// The "Add an API" wizard: read an OpenAPI file into actions, and say what the rules would decide
// about one call. Neither saves anything or calls the API.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"bap-layers/openapi"

	"bap-controlplane/internal/policy"
)

const maxOpenAPIFile = 1 << 20

func (s *Server) handleAPIPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Gateway    string `json:"gateway"`
		Name       string `json:"name"`
		URL        string `json:"url"`
		SecretName string `json:"secret_name"`
		OpenAPI    string `json:"openapi"`
	}
	// JSON escaping makes the request larger than the file it carries.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*maxOpenAPIFile)).Decode(&req); err != nil || len(req.OpenAPI) > maxOpenAPIFile {
		writeError(w, http.StatusBadRequest, "The file is too large (1 MB at most) or the request is not valid")
		return
	}
	api, skipped, err := openapi.Import([]byte(req.OpenAPI), req.Name, req.URL, req.SecretName)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out := setupAPI{Gateway: req.Gateway, Name: api.Name, URL: api.URL, SecretName: api.SecretName, Actions: api.Actions}
	if err := checkAPI(out); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"api": out, "skipped": append([]string{}, skipped...)})
}

// handleCallCheck answers from the freeze, the grant rules and the call rules in force.
func (s *Server) handleCallCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Agent    string          `json:"agent"`
		Action   string          `json:"action"`
		Resource string          `json:"resource"`
		Fields   json.RawMessage `json:"fields"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil ||
		req.Agent == "" || req.Action == "" || req.Resource == "" {
		writeError(w, http.StatusBadRequest, "Say which agent, action and resource")
		return
	}
	decision, reason := s.checkCall(strings.ToLower(req.Agent), req.Action, req.Resource, string(req.Fields))
	writeJSON(w, http.StatusOK, map[string]any{"decision": decision, "reasons": []string{reason}})
}

func (s *Server) checkCall(agent, action, resource, fields string) (decision, reason string) {
	if s.policyStore.GetBundle().KillSwitch {
		return "refuse", "All agents are frozen."
	}
	resource, _, _ = strings.Cut(resource, "?")
	grants := s.policyStore.GrantDecider()
	if grants.Enforced() {
		if why := grants.Refusal(policy.GrantSubject{AgentType: agent}, action, resource); why != "" {
			return "refuse", why
		}
	} else if !s.rulesOffAllowed(time.Now()) {
		return "refuse", "Grant rules are off and there is no admin exception."
	}
	rules, err := s.matchingCallRules(action, resource)
	if err != nil {
		return "refuse", err.Error()
	}
	if _, err := checkCallFields(rules, fields); err != nil {
		return "refuse", err.Error()
	}
	if each, _ := approvesEachTime(rules); each {
		return "ask", "A person must approve this call."
	}
	return "allow", "The rules allow this call."
}
