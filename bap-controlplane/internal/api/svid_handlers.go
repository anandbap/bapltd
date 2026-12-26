package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"bap-controlplane/pkg/jose"
)

// handleSVIDIssue gives an enrolled workstation—or one of its registered agent instances—a
// short-lived JWT-SVID good for one audience. By default the subject is the calling workstation's
// SPIFFE ID; when instance_id is provided alongside a DPoP proof from that instance's key, the
// subject is the instance's own SPIFFE ID (spiffe://<td>/role/<d>/session/<x>). A request
// cannot name an arbitrary subject.
func (s *Server) handleSVIDIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "A workstation credential is required")
		return
	}
	if s.policyStore != nil && s.fleetFrozen() {
		s.auditRefusal(layerKillSwitch, "SVID", "svid for "+claims.AgentID, "the fleet is frozen")
		writeError(w, http.StatusForbidden, "SVID issuance is disabled while the fleet kill-switch is active")
		return
	}
	if s.registry != nil {
		if s.registry.WorkstationBlocked(claims.InstanceID, claims.AppID, true) {
			writeError(w, http.StatusForbidden, "Workstation is frozen or blocked by administrator")
			return
		}
		if ag, gerr := s.registry.Get(claims.Sub); gerr == nil && ag != nil && ag.RecoveryOnly {
			writeError(w, http.StatusForbidden, "Workstation requires re-enrollment before minting SVIDs")
			return
		}
	}
	issuer := s.minter.SVID()
	if issuer == nil {
		writeError(w, http.StatusServiceUnavailable, "JWT-SVIDs are not available on this control plane")
		return
	}
	var req struct {
		Audience   []string `json:"audience"`
		Alg        string   `json:"alg"`
		InstanceID string   `json:"instance_id,omitempty"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Body must be JSON with audience (a list) and optionally alg or instance_id")
		return
	}
	subject := claims.SPIFFEID
	assurance := ""
	if req.InstanceID != "" {
		if s.instances == nil {
			writeError(w, http.StatusServiceUnavailable, "Instance registry is unavailable")
			return
		}
		inst, ok := s.instances.Get(req.InstanceID)
		if !ok || inst.Host != claims.AgentID {
			writeError(w, http.StatusForbidden, "Unknown instance for this host")
			return
		}
		if !s.instances.Usable(inst.ID) {
			writeError(w, http.StatusForbidden, "Instance, or an ancestor of it, is revoked")
			return
		}
		if s.policyStore != nil {
			if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, skipKillSwitch: true, skipRules: true, skipScopes: true}); layer != "" {
				s.auditRefusal(layer, "SVID", "svid for "+inst.ID, reason)
				writeError(w, http.StatusForbidden, reason)
				return
			}
		}
		hostToken := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/svid/jwt", hostToken, inst.JKT); err != nil {
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
			writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
			return
		}
		subject = inst.ID
		assurance = inst.Assurance
	}
	now := time.Now()
	token, c, err := issuer.Issue(subject, req.Audience, req.Alg, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{
		"svid":       token,
		"spiffe_id":  c.Sub,
		"audience":   c.Aud,
		"alg":        orDefault(req.Alg, "ES256"),
		"expires_at": time.Unix(c.Exp, 0).UTC().Format(time.RFC3339),
	}
	if req.InstanceID != "" {
		resp["instance_id"] = req.InstanceID
		resp["assurance"] = assurance
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSVIDBundle publishes the keys that verify JWT-SVIDs, in the SPIFFE bundle format. These keys are
// separate from the grant keys: a key here never verifies a grant.
func (s *Server) handleSVIDBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	issuer := s.minter.SVID()
	if issuer == nil {
		writeError(w, http.StatusServiceUnavailable, "JWT-SVIDs are not available on this control plane")
		return
	}
	keys := issuer.Bundle().Keys
	if r.URL.Query().Get("standard") == "true" || r.URL.Query().Get("standard") == "1" {
		filtered := make([]jose.JWK, 0, len(keys))
		for _, k := range keys {
			if k.Kty == "EC" || k.Kty == "RSA" {
				filtered = append(filtered, k)
			}
		}
		keys = filtered
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, struct {
		Keys        []jose.JWK `json:"keys"`
		RefreshHint int        `json:"spiffe_refresh_hint"`
		Sequence    int        `json:"spiffe_sequence"`
	}{keys, 300, 1})
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
