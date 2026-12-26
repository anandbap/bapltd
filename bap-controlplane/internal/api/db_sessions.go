package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/dbcert"
	"bap-controlplane/pkg/types"
)

const (
	maxProxySessions = 5000
	maxProxyEvents   = 2000
)

type proxySession struct {
	Serial     string `json:"serial"`
	InstanceID string `json:"instance_id"`
	Resource   string `json:"resource"`
}

type proxyEvent struct {
	proxySession
	Action    string `json:"action"` // db.connect or db.query
	Statement string `json:"statement,omitempty"`
}

// handleDatabaseSessions is what a database proxy calls, at each new connection and then every few
// seconds: it names the sessions it holds open and reports what they ran. The answer names the sessions
// that must be closed now. A database checks a certificate only at login, so this is how a removed rule
// or a revoked agent reaches a session that is already open.
func (s *Server) handleDatabaseSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<23)
	var req struct {
		Sessions []proxySession `json:"sessions"`
		Events   []proxyEvent   `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	if len(req.Sessions) > maxProxySessions || len(req.Events) > maxProxyEvents {
		writeError(w, http.StatusRequestEntityTooLarge, "Too many sessions or events in one call")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	events := make([]audit.Event, 0, len(req.Events))
	record := func(p proxySession, action, decision, command, reason string) {
		events = append(events, audit.Event{
			Source: "db-proxy", Executable: "DB_PROXY", InstanceID: p.InstanceID, Timestamp: now,
			CanonicalAction: action, CanonicalResource: p.Resource,
			Decision: decision, FullCommand: command, Reason: reason,
		})
	}
	// Decide first, so a connection that is refused is not also recorded as opened.
	refused, layers := map[string]string{}, map[string]string{}
	for _, p := range req.Sessions {
		if err := s.databaseAccess(p.InstanceID, p.Resource); err != nil {
			refused[p.Serial] = err.Error()
			var by *layerError
			if errors.As(err, &by) {
				layers[p.Serial] = by.layer
			}
		}
	}
	for _, e := range req.Events {
		action, command := "db.query", e.Statement
		if e.Action == dbcert.Action {
			if _, no := refused[e.Serial]; no {
				continue
			}
			action, command = dbcert.Action, "database session opened"
		}
		record(e.proxySession, action, "ALLOW", command, "certificate "+e.Serial)
	}
	for _, p := range req.Sessions {
		if reason, no := refused[p.Serial]; no {
			if layer := layers[p.Serial]; layer != "" {
				reason = withLayer(layer, reason)
			}
			record(p, dbcert.Action, "DENY", "database session refused", reason)
		}
	}
	if len(events) > 0 {
		if s.auditStore == nil {
			writeError(w, http.StatusServiceUnavailable, "The audit store is unavailable")
			return
		}
		if _, err := s.auditStore.Ingest(events); err != nil {
			writeError(w, http.StatusServiceUnavailable, "The events could not be recorded")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"refused": refused})
}

// databaseAccess reports whether this agent instance may use this database role right now.
func (s *Server) databaseAccess(instanceID, resource string) error {
	if _, err := dbcert.ParseTarget(resource); err != nil {
		return err
	}
	inst, ok := s.instances.Get(instanceID)
	if !ok || !s.instances.Usable(instanceID) {
		return errors.New("agent instance is unknown or revoked")
	}
	host, err := s.registry.Get(inst.Host)
	if err != nil || host.Status != types.StatusActive || host.RecoveryOnly {
		return errors.New("the agent's host is not active")
	}
	if layer, reason := s.permissionRefusal(permissionQuery{skipRoleTrust: true, skipRules: true, skipScopes: true}); layer != "" {
		return &layerError{layer, reason}
	}
	for _, owner := range []string{host.UserEmail, host.OwnerEmail} {
		if owner != "" && s.sessionStore != nil && s.sessionStore.IsUserRevoked(owner) {
			return errors.New("the owner's access is revoked")
		}
	}
	if layer, reason := s.permissionRefusal(permissionQuery{inst: inst, action: dbcert.Action, resource: resource,
		scopes: host.PermittedScopes, skipKillSwitch: true, notEnforced: "grant rules are not enforced"}); layer != "" {
		return &layerError{layer, reason}
	}
	return nil
}

// layerError is a refusal that knows which permission layer made it.
type layerError struct{ layer, reason string }

func (e *layerError) Error() string { return e.reason }
