package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/tenancy"
)

// enrollingAsset is the asset id a registration will be bound to.
func (s *Server) enrollingAsset(instanceID, reported string) string {
	reported = strings.TrimSpace(reported)
	if !validAssetID(reported) {
		reported = ""
	}
	if reported == "" {
		if asset, ok := s.policyStore.EnrolledAsset(instanceID); ok && asset != "" {
			return asset
		}
	}
	return policy.EnrolledAssetFor(instanceID, reported)
}

// finishDeviceSignIn enrolls the machine for the person the company provider vouched for, into the
// Enclave their groups map to.
func (s *Server) finishDeviceSignIn(w http.ResponseWriter, r *http.Request, state string) {
	userCode, bound := deviceStateCode(r)
	if !bound || !slices.Contains(s.signInProviders(), "company") {
		writeError(w, http.StatusForbidden, "Confirm the code at /device in this browser, then sign in")
		return
	}
	who, err := s.oidcUser(r.URL.Query().Get("code"), s.minter.Issuer()+"/admin/callback",
		keyed(s.mcpKey("admin-verifier"), state), keyed(s.mcpKey("admin-nonce"), state))
	if err != nil || who.Email == "" {
		writeError(w, http.StatusForbidden, "The sign-in could not be verified")
		return
	}
	session, err := s.authorizeDeviceSession(userCode, who.Email, "", "company", who.Groups)
	if err != nil {
		http.Error(w, "Authorization failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/device/success?"+url.Values{"user_email": {session.UserEmail}, "provider": {session.Provider}}.Encode(), http.StatusSeeOther)
}

// The tenancy routes. The first three are Enclave-scoped: every other admin route needs a Realm role.
func (s *Server) registerTenancyRoutes() {
	s.mux.HandleFunc("/api/v1/tenancy", s.requireTenancyRole(s.handleTenancy))
	s.mux.HandleFunc("/api/v1/tenancy/layer", s.requireTenancyRole(s.handleLayer))
	s.mux.HandleFunc("/api/v1/tenancy/what-if", s.requireTenancyRole(s.handleWhatIf))
	s.mux.HandleFunc("/api/v1/tenancy/exceptions", s.requireAdminAuth(s.handleAddException))
	s.mux.HandleFunc("/api/v1/tenancy/exceptions/revoke", s.requireAdminAuth(s.handleRevokeException))
	s.mux.HandleFunc("/api/v1/tenancy/enclaves/admins", s.requireAdminAuth(s.handleEnclaveRoles))
	s.mux.HandleFunc("/api/v1/tenancy/enclaves", s.requireAdminAuth(s.handleAddEnclave))
	s.mux.HandleFunc("/api/v1/tenancy/enclaves/groups", s.requireAdminAuth(s.handleEnclaveGroups))
	s.mux.HandleFunc("/api/v1/tenancy/machines", s.requireAdminAuth(s.handleMoveMachine))
}

func (s *Server) handleTenancy(w http.ResponseWriter, r *http.Request, c tenancyCaller) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	enclaves, err := s.tenancy.Enclaves()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	enclaves = slices.DeleteFunc(enclaves, func(n tenancy.Node) bool { return !c.reads(n) })
	writeJSON(w, http.StatusOK, map[string]any{"realm": s.tenancy.Realm(), "enclaves": enclaves})
}

// tenancyRequest reads the body of a change.
func tenancyRequest(w http.ResponseWriter, r *http.Request, out any) bool {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(out); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func (s *Server) recordTenancyChange(r *http.Request, what string) {
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-admin", Executable: "TENANCY", FullCommand: what, Decision: "allowed", UserEmail: s.adminName(r),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}})
	}
}

func (s *Server) handleAddEnclave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	// Checked first, so that a refused request leaves no Enclave behind.
	existing, err := s.tenancy.Enclaves()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, n := range existing {
		for _, g := range req.Groups {
			if slices.Contains(n.Groups, strings.TrimSpace(g)) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("group %q is already mapped to %s", strings.TrimSpace(g), n.Name))
				return
			}
		}
	}
	node, err := s.tenancy.AddEnclave(req.Name)
	if err == nil {
		err = s.tenancy.SetGroups(node.ID, req.Groups)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordTenancyChange(r, fmt.Sprintf("add enclave %q groups %q", node.Name, req.Groups))
	writeJSON(w, http.StatusCreated, map[string]any{"id": node.ID, "name": node.Name, "groups": req.Groups})
}

func (s *Server) handleEnclaveGroups(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enclave string   `json:"enclave"`
		Groups  []string `json:"groups"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	id, err := s.tenancy.EnclaveNamed(req.Enclave)
	if err == nil {
		err = s.tenancy.SetGroups(id, req.Groups)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordTenancyChange(r, fmt.Sprintf("enclave %q groups %q", req.Enclave, req.Groups))
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "groups": req.Groups})
}

// handleMoveMachine is the only way a machine changes Enclave.
func (s *Server) handleMoveMachine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Asset   string `json:"asset"`
		Enclave string `json:"enclave"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	if _, ok := s.tenancy.Membership(req.Asset); !ok {
		writeError(w, http.StatusNotFound, "no enrolled machine has that asset id")
		return
	}
	id, err := s.tenancy.EnclaveNamed(req.Enclave)
	if err == nil {
		err = s.tenancy.AssignMachine(req.Asset, id)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, instance := range s.policyStore.InstancesOf(req.Asset) {
		s.registry.SetTenancy(instance, s.tenancy.Realm().ID, id)
	}
	s.recordTenancyChange(r, fmt.Sprintf("move machine %q to enclave %q", req.Asset, req.Enclave))
	m, _ := s.tenancy.Membership(req.Asset)
	writeJSON(w, http.StatusOK, m)
}
