package api

import (
	"encoding/json"
	"net/http"
	"time"
)

// handleInstanceIdentity gives a registered instance a short token saying who it is, for one
// audience. It takes the instance's own proof.
func (s *Server) handleInstanceIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	var req struct {
		InstanceID string `json:"instance_id"`
		Audience   string `json:"audience"`
		SessionID  string `json:"session_id"`
		BinaryHash string `json:"binary_hash"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil ||
		req.Audience == "" || len(req.Audience) > 512 || len(req.SessionID) > 256 || len(req.BinaryHash) > 128 {
		writeError(w, http.StatusBadRequest, "instance_id and audience are required")
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID {
		writeError(w, http.StatusForbidden, "Unknown instance for this host")
		return
	}
	if !s.instances.Usable(inst.ID) {
		writeError(w, http.StatusForbidden, "Instance, or an ancestor of it, is revoked")
		return
	}
	if s.registry.WorkstationBlocked(agent.InstanceID, agent.AppID, true) {
		writeError(w, http.StatusForbidden, "Workstation is frozen or blocked by administrator")
		return
	}
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/instances/identity", hostToken, inst.JKT); err != nil {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, skipKillSwitch: true, skipRules: true, skipScopes: true}); layer != "" {
		s.auditRefusal(layer, "IDENTITY", "identity for "+inst.ID, reason)
		writeError(w, http.StatusForbidden, reason)
		return
	}
	s.instances.SetBinaryHash(inst.ID, req.BinaryHash)
	token, expires, err := s.minter.MintIdentity(inst, req.Audience, req.SessionID, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "expires_at": expires.UTC().Format(time.RFC3339)})
}
