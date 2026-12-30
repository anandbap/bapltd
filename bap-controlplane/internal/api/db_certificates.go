package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/attestation"
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/dbcert"
)

// dbAuthority opens the database login CA on first use. The feature is off unless the operator names
// a directory for the CA in BAP_DB_CA_DIR; production never creates a CA by itself.
type dbAuthority struct {
	once sync.Once
	ca   *dbcert.Authority
	err  error
}

var errDBCertsOff = errors.New("database certificates are off: set BAP_DB_CA_DIR on the control plane")

func (s *Server) databaseCA() (*dbcert.Authority, error) {
	s.dbCA.once.Do(func() {
		dir := strings.TrimSpace(os.Getenv("BAP_DB_CA_DIR"))
		if dir == "" {
			s.dbCA.err = errDBCertsOff
			return
		}
		s.dbCA.ca, s.dbCA.err = dbcert.Open(dir, !s.IsProductionMode())
	})
	return s.dbCA.ca, s.dbCA.err
}

func (s *Server) writeDBCAError(w http.ResponseWriter, err error) {
	if errors.Is(err, errDBCertsOff) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	// The cause names files on the control plane, so it is not returned to the caller.
	writeError(w, http.StatusInternalServerError, "The database CA could not be opened")
}

// handleDatabaseCA serves the CA certificate a database is configured to trust.
func (s *Server) handleDatabaseCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ca, err := s.databaseCA()
	if err != nil {
		s.writeDBCAError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write(ca.CertificatePEM())
}

// handleDatabaseCertificate gives an agent instance a short-lived certificate to log in to one
// database role. The caller keeps its private key: it sends a signing request.
//
// A login certificate cannot be withdrawn once signed, so this is stricter than a grant: a grant rule
// must name the operation, and with enforcement off nothing is issued.
func (s *Server) handleDatabaseCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		if msg == "Fleet is frozen" {
			s.auditRefusal(layerKillSwitch, "DB_CERTIFICATE", "db-certificate", msg)
		}
		writeError(w, status, msg)
		return
	}
	ca, err := s.databaseCA()
	if err != nil {
		s.writeDBCAError(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		InstanceID string `json:"instance_id"`
		SessionID  string `json:"session_id"`
		BinaryHash string `json:"binary_hash"`
		Resource   string `json:"resource"`
		CSR        string `json:"csr"`
		TTLSecs    int    `json:"ttl_seconds,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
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
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/instances/db-certificate", hostToken, inst.JKT); err != nil {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	refuse := func(reason string) {
		s.auditDatabaseCertificate("DENY", inst.ID, req.Resource, reason)
		writeError(w, http.StatusForbidden, reason)
	}
	owner := agent.UserEmail
	if owner == "" {
		owner = agent.OwnerEmail
	}
	if err := s.checkGrantRun(req.SessionID, agent.InstanceID, agent.AppID, owner); err != nil {
		refuse(err.Error())
		return
	}
	imageErr := attestation.VerifyBinaryImage(agent, req.BinaryHash)
	s.recordImageAttestation(agent, req.SessionID, imageErr)
	if imageErr != nil {
		refuse("Binary image attestation failed: " + imageErr.Error())
		return
	}
	target, err := dbcert.ParseTarget(req.Resource)
	if err != nil {
		refuse(err.Error())
		return
	}
	// The kill switch was checked with the host credential.
	if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, action: dbcert.Action, resource: req.Resource,
		scopes: agent.PermittedScopes, skipKillSwitch: true,
		notEnforced: "grant rules: database certificates are issued only while grant rules are enforced"}); layer != "" {
		s.auditDatabaseCertificate("DENY", inst.ID, req.Resource, withLayer(layer, reason))
		if layer == layerScopes {
			reason = "Host scopes: " + reason
		}
		writeError(w, http.StatusForbidden, reason)
		return
	}
	ttl := time.Duration(req.TTLSecs) * time.Second
	use := s.accessFor(inst, dbcert.Action, req.Resource)
	if !use.until.IsZero() {
		left := time.Until(use.until)
		if left < dbcert.MinTTL {
			refuse("grant rules: the approved access has ended")
			return
		}
		if ttl == 0 {
			ttl = dbcert.DefaultTTL
		}
		if ttl > left {
			ttl = left
		}
	}
	issued, err := ca.Issue([]byte(req.CSR), target, inst.ID, ttl)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auditAccessGrant(use, inst.ID, issued.Serial)
	s.auditDatabaseCertificate("ALLOW", inst.ID, req.Resource, fmt.Sprintf("database certificate %s for %s, expires %s",
		issued.Serial, req.Resource, issued.ExpiresAt.Format(time.RFC3339)))
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": string(issued.CertificatePEM), "serial": issued.Serial, "expires_at": issued.ExpiresAt,
		"database": target.Database, "role": target.Role, "instance_id": inst.ID,
	})
}

// The resource is recorded as its own field, so the databases that were reached can be listed.
func (s *Server) auditDatabaseCertificate(decision, instanceID, resource, reason string) {
	if s.auditStore == nil {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		Source: "controlplane-grants", Executable: "DB_CERTIFICATE", FullCommand: "db-certificate " + instanceID,
		Decision: decision, Reason: reason, Timestamp: time.Now().UTC().Format(time.RFC3339),
		InstanceID: instanceID, CanonicalAction: dbcert.Action, CanonicalResource: bounded(resource),
	}})
}
