package api

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"bap-controlplane/internal/authority"
	"bap-controlplane/internal/evidence"
	"bap-controlplane/internal/workload"
	proto "bap-controlplane/pkg/workloadproto"

	_ "modernc.org/sqlite"
)

const defaultWorkloadIssuerID = "bap-controlplane"

// initWorkloadIssuer initializes the real SQLite-backed managed workload issuer.
// If no persistence DB is configured (e.g. in-memory tests), an isolated in-memory
// SQLite database with MaxOpenConns(1) is opened.
func initWorkloadIssuer(persistDB *sql.DB) *workload.Issuer {
	db := persistDB
	if db == nil {
		var err error
		db, err = sql.Open("sqlite", ":memory:")
		if err != nil {
			panic("workload: failed to open sqlite memory db: " + err.Error())
		}
	}
	// The issuer requires one connection. The session store shares this pool; its only query made
	// while rows are open runs while loading, before this.
	db.SetMaxOpenConns(1)

	var priv ed25519.PrivateKey
	if seedB64 := strings.TrimSpace(os.Getenv("BAP_WORKLOAD_ISSUER_KEY")); seedB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(seedB64)
		if err != nil || len(raw) != ed25519.SeedSize {
			panic("workload: BAP_WORKLOAD_ISSUER_KEY must be a base64 Ed25519 seed of 32 bytes")
		}
		priv = ed25519.NewKeyFromSeed(raw)
	}
	if priv == nil {
		var err error
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic("workload: failed to generate issuer key: " + err.Error())
		}
		if persistDB != nil {
			log.Print("[workload] BAP_WORKLOAD_ISSUER_KEY is not set: managed credentials and grants stop verifying after a restart")
		}
	}

	issuer, err := workload.New(workload.Config{
		ID:  defaultWorkloadIssuerID,
		Key: priv,
		DB:  db,
	})
	if err != nil {
		panic("workload: failed to initialize issuer: " + err.Error())
	}
	return issuer
}

func (s *Server) registerManagedRoutes() {
	s.mux.HandleFunc("/api/v1/managed/pubkey", s.handleManagedPubKey)
	s.mux.HandleFunc("/api/v1/managed/definitions", s.requireAdminAuth(s.handleManagedApproveDefinition))
	s.mux.HandleFunc("/api/v1/managed/definitions/withdraw", s.requireAdminAuth(s.handleManagedWithdrawDefinition))
	s.mux.HandleFunc("/api/v1/managed/hosts", s.requireAdminAuth(s.handleManagedEnrollHost))
	s.mux.HandleFunc("/api/v1/managed/hosts/disable", s.requireAdminAuth(s.handleManagedDisableHost))
	// These four authenticate by signature, inside the issuer, so their size is bounded first.
	s.mux.HandleFunc("/api/v1/managed/challenge", limitBody(1<<16, s.handleManagedChallenge))
	s.mux.HandleFunc("/api/v1/managed/register", limitBody(1<<18, s.handleManagedRegister))
	s.mux.HandleFunc("/api/v1/managed/renew", limitBody(1<<18, s.handleManagedRenew))
	s.mux.HandleFunc("/api/v1/managed/delegations", s.requireAdminAuth(s.handleManagedDelegate))
	s.mux.HandleFunc("/api/v1/managed/policies", s.requireAdminAuth(s.handleManagedSetPolicy))
	s.mux.HandleFunc("/api/v1/managed/authorize", limitBody(1<<18, s.handleManagedAuthorize))
	s.mux.HandleFunc("/api/v1/managed/resource-keys", s.requireAdminAuth(s.handleManagedResourceKey))
	s.mux.HandleFunc("/api/v1/managed/approvals", s.requireAdminAuth(s.handleManagedApproveDecision))
	s.mux.HandleFunc("/api/v1/managed/instances/end", s.requireAdminAuth(s.handleManagedEndInstance))
	s.mux.HandleFunc("/api/v1/managed/grants/revoke", s.requireAdminAuth(s.handleManagedRevokeGrant))
	s.mux.HandleFunc("/api/v1/managed/status", s.viewerOrWorkstation(s.handleManagedStatus))
	s.mux.HandleFunc("/api/v1/managed/events", s.requireAdminViewer(s.handleManagedEvents))
	s.mux.HandleFunc("/api/v1/managed/evidence/reconcile", s.requireAdminViewer(limitBody(16<<20, s.handleManagedEvidenceReconcile)))
}

func limitBody(limit int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next(w, r)
	}
}

// handleManagedResourceKey enrolls the key a resource server signs its receipts with.
func (s *Server) handleManagedResourceKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Observer  string `json:"observer"`
		PublicKey []byte `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	pub, err := proto.ParsePublicKey(req.PublicKey)
	if err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid public_key: " + err.Error()})
		return
	}
	if err := s.workloadIssuer.EnrollResourceKey(req.Observer, pub); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusCreated, map[string]string{"status": "enrolled", "observer": req.Observer})
}

func writeManagedJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeManagedErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, workload.ErrRefused) || errors.Is(err, proto.ErrSignature) {
		status = http.StatusForbidden
	}
	writeManagedJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) handleManagedPubKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pkix, err := proto.MarshalPublicKey(s.workloadIssuer.PublicKey())
	if err != nil {
		writeManagedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]any{
		"issuer_id":  defaultWorkloadIssuerID,
		"public_key": pkix,
	})
}

func (s *Server) handleManagedApproveDefinition(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var def workload.Definition
	if err := json.NewDecoder(r.Body).Decode(&def); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.ApproveDefinition(def); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusCreated, map[string]string{
		"status":  "approved",
		"name":    def.Name,
		"version": def.Version,
	})
}

func (s *Server) handleManagedWithdrawDefinition(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.WithdrawDefinition(req.Name, req.Version); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"status": "withdrawn"})
}

func (s *Server) handleManagedEnrollHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		HostID            string `json:"host_id"`
		LauncherPublicKey []byte `json:"launcher_public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	pub, err := proto.ParsePublicKey(req.LauncherPublicKey)
	if err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid launcher_public_key: " + err.Error()})
		return
	}
	if err := s.workloadIssuer.EnrollHost(req.HostID, pub); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusCreated, map[string]string{
		"status":  "enrolled",
		"host_id": req.HostID,
	})
}

func (s *Server) handleManagedDisableHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		HostID string `json:"host_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.DisableHost(req.HostID); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleManagedChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		HostID string `json:"host_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	nonce, err := s.workloadIssuer.Challenge(req.HostID)
	if err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"nonce": nonce})
}

func (s *Server) handleManagedRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Attestation string `json:"attestation"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cred, err := s.workloadIssuer.Register(req.Attestation)
	if err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"credential": cred})
}

func (s *Server) handleManagedRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Credential string `json:"credential"`
		Proof      string `json:"proof"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cred, err := s.workloadIssuer.Renew(req.Credential, req.Proof)
	if err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"credential": cred})
}

func (s *Server) handleManagedDelegate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var del authority.Delegation
	if err := json.NewDecoder(r.Body).Decode(&del); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.Delegate(del); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{
		"status":      "delegated",
		"instance_id": del.InstanceID,
	})
}

func (s *Server) handleManagedSetPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Audience string           `json:"audience"`
		Rules    []authority.Rule `json:"rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.SetResourcePolicy(req.Audience, req.Rules); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{
		"status":   "updated",
		"audience": req.Audience,
	})
}

func (s *Server) handleManagedAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Credential string            `json:"credential"`
		Proof      string            `json:"proof"`
		Audience   string            `json:"audience"`
		Request    authority.Request `json:"request"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	res, err := s.workloadIssuer.Authorize(req.Credential, req.Proof, workload.AuthorizeCall{
		Audience: req.Audience,
		Request:  req.Request,
	})
	if err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, res)
}

func (s *Server) handleManagedApproveDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DecisionID string `json:"decision_id"`
		Approver   string `json:"approver"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	ttl := 5 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	// A signed-in approver is named by the sign-in. The administrator token names no person, so a
	// name sent with it is recorded as unverified.
	approver := ""
	if signedIn, err := s.parseApproverCookie(r); err == nil {
		approver = signedIn.Email
	} else if name := strings.TrimSpace(req.Approver); name != "" {
		approver = "admin-token (unverified: " + name + ")"
	}
	if err := s.workloadIssuer.Approve(req.DecisionID, approver, ttl); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{
		"status":      "approved",
		"decision_id": req.DecisionID,
	})
}

func (s *Server) handleManagedEndInstance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		InstanceID string `json:"instance_id"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.EndInstance(req.InstanceID, req.Reason); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{
		"status":      "ended",
		"instance_id": req.InstanceID,
	})
}

func (s *Server) handleManagedRevokeGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GrantID string `json:"grant_id"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.workloadIssuer.RevokeGrant(req.GrantID, req.Reason); err != nil {
		writeManagedErr(w, err)
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{
		"status":   "revoked",
		"grant_id": req.GrantID,
	})
}

func (s *Server) handleManagedStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok, err := s.workloadIssuer.Status()
	if err != nil {
		writeManagedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]string{"status": tok})
}

func (s *Server) handleManagedEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	events, err := s.workloadIssuer.Events()
	if err != nil {
		writeManagedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeManagedJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleManagedEvidenceReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IncludeIssuer bool              `json:"include_issuer"`
		Streams       []evidence.Stream `json:"streams"`
		ResourceKeys  map[string][]byte `json:"resource_keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	streams := make([]evidence.Stream, 0, len(req.Streams)+1)
	if req.IncludeIssuer {
		events, err := s.workloadIssuer.Events()
		if err != nil {
			writeManagedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		streams = append(streams, evidence.Stream{
			Observer: "issuer:" + defaultWorkloadIssuerID,
			Events:   events,
		})
	}
	for _, stream := range req.Streams {
		if strings.HasPrefix(stream.Observer, "issuer:") {
			writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "issuer events come only from this issuer; use include_issuer"})
			return
		}
		streams = append(streams, stream)
	}

	// Receipts verify only with enrolled keys. A key sent with the request must match.
	keys, err := s.workloadIssuer.ResourceKeys()
	if err != nil {
		writeManagedJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	for observer, raw := range req.ResourceKeys {
		sent, err := proto.ParsePublicKey(raw)
		enrolled, ok := keys[observer].(interface{ Equal(crypto.PublicKey) bool })
		if err != nil || !ok || !enrolled.Equal(sent) {
			writeManagedJSON(w, http.StatusBadRequest, map[string]string{"error": "resource key for " + observer + " is not the enrolled one"})
			return
		}
	}
	report := evidence.Reconcile(streams, keys)
	writeManagedJSON(w, http.StatusOK, report)
}
