package identityd

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"bap-edge/internal/jose"
)

type accessRequest struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Purpose  string `json:"purpose"`
	Minutes  int    `json:"minutes,omitempty"`
}

// handleAccessRequest files a time-limited access request for the caller's own instance. It grants
// nothing: an administrator decides on the control plane.
func (s *Service) handleAccessRequest(w http.ResponseWriter, r *http.Request) {
	inst, _, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	var req accessRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
		fail(w, http.StatusBadRequest, "invalid access request")
		return
	}
	host, err := s.hostToken()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/access-requests"
	proof, err := jose.NewDPoP(inst.key, http.MethodPost, uri, host, time.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var out json.RawMessage
	if err := s.post(uri, host, proof, map[string]any{"instance_id": inst.ID, "action": req.Action,
		"resource": req.Resource, "purpose": req.Purpose, "minutes": req.Minutes}, &out); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}
