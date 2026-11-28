package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/types"
)

// handleZSPGrantsSync ingests and persists ZSP task grants and receipts into SQLite.
func (s *Server) handleZSPGrantsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	if s.sessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Session store unavailable")
		return
	}

	var payload json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	var grants []*types.TaskGrant
	if err := json.Unmarshal(payload, &grants); err != nil {
		var single types.TaskGrant
		if errSingle := json.Unmarshal(payload, &single); errSingle != nil {
			writeError(w, http.StatusBadRequest, "Payload must be a TaskGrant or array of TaskGrants")
			return
		}
		grants = []*types.TaskGrant{&single}
	}

	accepted := grants
	if claims != nil {
		accepted = s.workstationGrants(claims, grants)
	}

	if err := s.sessionStore.SaveZSPGrants(accepted); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to persist ZSP grants: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "synced",
		"count":    len(accepted),
		"rejected": len(grants) - len(accepted),
	})
}

// workstationGrants keeps the records a workstation may write, those of its own sessions, under its
// own user. A record cannot move to another session, so no workstation can rewrite another's.
func (s *Server) workstationGrants(claims *authz.GrantClaims, grants []*types.TaskGrant) []*types.TaskGrant {
	own := make([]*types.TaskGrant, 0, len(grants))
	for _, g := range grants {
		if g == nil || g.GrantID == "" {
			continue
		}
		// A closed or revoked session still takes records: they are evidence of what it did.
		if sess, err := s.sessionStore.GetSummary(g.SessionID); err != nil || sess.InstanceID != claims.InstanceID {
			continue
		}
		if existing, err := s.sessionStore.GetZSPGrant(g.GrantID); err == nil && existing.SessionID != g.SessionID {
			continue
		}
		g.HumanOwner = s.workstationUser(claims)
		own = append(own, g)
	}
	return own
}

// handleZSPGrants lists grants with rich details, optionally filtered by session_id.
func (s *Server) handleZSPGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.sessionReader(w, r)
	if !ok {
		return
	}

	if s.sessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Session store unavailable")
		return
	}

	sessionID := r.URL.Query().Get("session_id")
	limit := 100
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			limit = l
		}
	}

	grants, err := s.sessionStore.ListZSPGrants(sessionID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list ZSP grants: "+err.Error())
		return
	}
	if claims != nil {
		own := make([]*types.TaskGrant, 0, len(grants))
		for _, g := range grants {
			if s.ownsSession(claims, g.SessionID) {
				own = append(own, g)
			}
		}
		grants = own
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"count":  len(grants),
		"grants": grants,
	})
}

// handleZSPGrantByID retrieves a single grant and its full details by ID.
func (s *Server) handleZSPGrantByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.sessionReader(w, r)
	if !ok {
		return
	}

	if s.sessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Session store unavailable")
		return
	}

	grantID := strings.TrimPrefix(r.URL.Path, "/api/v1/zsp/grants/")
	grantID = strings.TrimSpace(grantID)
	if grantID == "" {
		writeError(w, http.StatusBadRequest, "grant_id is required")
		return
	}

	grant, err := s.sessionStore.GetZSPGrant(grantID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Grant not found: "+err.Error())
		return
	}
	// Another workstation's record is answered like an unknown one.
	if claims != nil && !s.ownsSession(claims, grant.SessionID) {
		writeError(w, http.StatusNotFound, "Grant not found")
		return
	}

	writeJSON(w, http.StatusOK, grant)
}
