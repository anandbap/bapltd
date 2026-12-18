package api

import (
	"encoding/json"
	"net/http"
	"time"

	"bap-controlplane/pkg/jose"
)

// handleSVIDIssue gives an enrolled workstation a JWT-SVID: a short-lived token saying "I am this
// workstation", good for one audience. The workstation credential proves who is asking, and the subject
// is always that workstation's own SPIFFE ID. A request cannot name a different subject, and a field
// that tries to is refused, not ignored.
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
	if s.policyStore != nil && s.policyStore.GetBundle().KillSwitch {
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
		Audience []string `json:"audience"`
		Alg      string   `json:"alg"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Body must be JSON with audience (a list) and optionally alg")
		return
	}
	now := time.Now()
	token, c, err := issuer.Issue(claims.SPIFFEID, req.Audience, req.Alg, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"svid":       token,
		"spiffe_id":  c.Sub,
		"audience":   c.Aud,
		"alg":        orDefault(req.Alg, "ES256"),
		"expires_at": time.Unix(c.Exp, 0).UTC().Format(time.RFC3339),
	})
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
