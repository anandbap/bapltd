package api

// Earlier policies: anyone who may read the console sees them, an administrator restores one.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/types"
)

func (s *Server) handlePolicyHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	versions := s.policyStore.History()
	if versions == nil {
		versions = []policy.PastPolicy{}
	}
	bundle := s.policyStore.GetBundle()
	writeJSON(w, http.StatusOK, map[string]any{"current_version": bundle.Version, "current_digest": bundle.Digest,
		"kill_switch": bundle.KillSwitch, "versions": versions})
}

func (s *Server) handlePolicyRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Version  uint64 `json:"version"`
		Expected uint64 `json:"expected_version"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "Say why you are restoring this policy")
		return
	}
	bundle, err := s.policyStore.Restore(req.Version, req.Expected, s.adminName(r), reason, time.Now())
	switch {
	case errors.Is(err, policy.ErrPolicyConflict):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, policy.ErrNoSuchVersion):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auditPolicyChange(r, "RESTORE_POLICY", bundle, map[string]any{"reason": reason, "restored_version": req.Version})
	writeJSON(w, http.StatusOK, bundle)
}

// auditPolicyChange records who changed the policy.
func (s *Server) auditPolicyChange(r *http.Request, action string, bundle policy.Bundle, details map[string]any) {
	if s.govStore == nil {
		return
	}
	details["digest"] = bundle.Digest
	_ = s.govStore.ExecuteAdminAction(types.AdminActionRequest{
		AdminID: s.adminName(r),
		Role:    types.RolePolicyAdmin,
		Action:  action,
		Target:  fmt.Sprintf("bundle:v%d", bundle.Version),
		Details: details,
	})
}
