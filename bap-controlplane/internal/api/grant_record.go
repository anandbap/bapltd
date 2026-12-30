package api

import (
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
	"bap-controlplane/pkg/types"
)

// isControlSource reports whether a source names a record only the control plane or a gateway writes.
func isControlSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return strings.HasPrefix(source, "controlplane") || source == "grant_consume" ||
		source == "resource_authorization" || source == "bap-gateway-pep"
}

// auditGrantDecision writes the chained record of one grant decision.
func (s *Server) auditGrantDecision(inst *instances.Instance, action, resource, sessionID, refusal string, grant *types.AcquireGrantResponse) {
	if s.auditStore == nil {
		return
	}
	ev := audit.Event{
		Source: audit.GrantSource, Executable: audit.GrantExecutable, ReportingLayer: "control-plane",
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		InstanceID: inst.ID, SPIFFEID: inst.ID, SessionID: sessionID,
		CanonicalAction: bounded(action), CanonicalResource: bounded(recordedResource(resource)),
		Decision: "DENY", Reason: bounded(refusal), Lineage: []string{inst.ID},
	}
	ev.FullCommand = "GRANT " + ev.CanonicalAction + " " + ev.CanonicalResource
	if chain, ok := s.lineage(inst); ok {
		ev.Lineage = make([]string, len(chain))
		for i, level := range chain {
			ev.Lineage[len(chain)-1-i] = level.ID
		}
	}
	if s.sessionStore != nil && sessionID != "" {
		if run, err := s.sessionStore.Get(sessionID); err == nil && run != nil && run.InstanceID != "" && run.InstanceID == s.hostInstanceID(inst.Host) {
			ev.UserEmail = run.UserEmail
		}
	}
	if grant != nil {
		ev.Decision, ev.GrantID = "ALLOW", grant.GrantID
		ev.GrantExpires = grant.ExpiresAt.UTC().Format(time.RFC3339)
		ev.ApprovalDetail = s.whatAllowed(inst, action, resource)
		if claims, err := s.minter.Verify(grant.Token); err == nil {
			ev.PolicyVersion = claims.PolicyVersion
			ev.GrantMaxUses = 1
			if claims.Constraints != nil && claims.Constraints.MaxUses > 0 {
				ev.GrantMaxUses = claims.Constraints.MaxUses
			}
		}
	}
	_, _ = s.auditStore.Ingest([]audit.Event{ev})
}

// hostInstanceID is the enrollment a session must belong to for its person to be the host's.
func (s *Server) hostInstanceID(host string) string {
	for _, agent := range s.registry.List() {
		if agent.AgentID == host {
			return agent.InstanceID
		}
	}
	return ""
}

// recordRevocation writes who revoked a grant, one event for it and for each grant under it.
func (s *Server) recordRevocation(r *http.Request, grantIDs []string, reason string) {
	if s.auditStore == nil {
		return
	}
	who := "admin token"
	if adminCredential(r) == "" {
		if person, ok := s.signedIn(r); ok {
			who = person.Email
		}
	}
	events := make([]audit.Event, 0, len(grantIDs))
	for _, id := range grantIDs {
		events = append(events, audit.Event{Source: "controlplane-admin", Executable: "grant.revoke", GrantID: bounded(id),
			UserEmail: who, Decision: "revoked", Reason: bounded(reason), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)})
	}
	_, _ = s.auditStore.Ingest(events)
}

// whatAllowed names the access or rule an issued grant rests on.
func (s *Server) whatAllowed(inst *instances.Instance, action, resource string) string {
	rules := s.policyStore.GrantRules()
	if !rules.Enforce {
		return "no rule: rules are not enforced"
	}
	if use := s.accessFor(inst, action, resource); use.id != "" {
		by := "unknown"
		if held, err := s.access.Get(use.id); err == nil && held.DecidedBy != "" {
			by = held.DecidedBy
		}
		return "access " + use.id + ", approved by " + by
	}
	if r, ok := rules.Match(inst.Definition, action, resource, time.Now()); ok {
		who := r.AddedBy
		if who == "" {
			who = "unknown"
		}
		return "rule: " + r.AgentType + " " + r.Action + " " + r.Resource + ", added by " + who
	}
	return "administrator's Cedar policy"
}
