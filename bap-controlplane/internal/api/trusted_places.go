package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
)

// handleTrustedPlaces lists and replaces the folders whose approved, protected code gets an
// enterprise identity. Running instances keep the tier they registered with.
func (s *Server) handleTrustedPlaces(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		var req struct {
			Places []string `json:"places"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		if err := s.policyStore.SetTrustedPlaces(req.Places); errors.Is(err, policy.ErrTrustedPlace) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to save the trusted places: "+err.Error())
			return
		}
		if s.auditStore != nil {
			_, _ = s.auditStore.Ingest([]audit.Event{{
				Source: "controlplane-grants", Executable: "TRUSTED_PLACES",
				FullCommand: "set " + strings.Join(s.policyStore.TrustedPlaces(), "; "),
				Decision:    "ADMITTED", Reason: "admin changed the trusted places", Timestamp: time.Now().UTC().Format(time.RFC3339),
			}})
		}
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	places := s.policyStore.TrustedPlaces()
	if places == nil {
		places = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"places": places})
}
