package api

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/instances"
)

// defaultCallReadCap bounds how many of the newest events the call views are built from.
const defaultCallReadCap = 5000

// CallDetail answers the six questions about one call. An empty value means there is no evidence.
type CallDetail struct {
	Call CallView `json:"call"`
	Who  struct {
		Person     string `json:"person,omitempty"`
		Definition string `json:"definition,omitempty"`
		Instance   string `json:"instance,omitempty"`
		Assurance  string `json:"assurance,omitempty"`
		Tier       string `json:"identity_tier,omitempty"` // "enterprise" or "local"
		Identity   string `json:"identity"`                // "instance" | "session label only" | "identity record unavailable"
		EnrolledTo string `json:"enrolled_to,omitempty"`   // whose machine it runs on, which is not acting for them
	} `json:"who"`
	OnBehalfOf struct {
		Person string   `json:"person,omitempty"`
		Chain  []string `json:"chain,omitempty"`
	} `json:"on_behalf_of"`
	Allowed struct {
		Action        string `json:"action,omitempty"`
		Resource      string `json:"resource,omitempty"`
		PolicyVersion string `json:"policy_version,omitempty"`
		GrantID       string `json:"grant_id,omitempty"`
		Expires       string `json:"expires,omitempty"`
		MaxUses       int    `json:"max_uses,omitempty"`
	} `json:"allowed"`
	AuthorizedBy struct {
		Policy   string `json:"policy"` // allow | deny | approval_required | ""
		Rule     string `json:"rule,omitempty"`
		Approver string `json:"approver,omitempty"` // a person only
	} `json:"authorized_by"`
	Did struct {
		Requested      string `json:"requested"`
		Decision       string `json:"decision"`
		ResourceStatus int    `json:"resource_status,omitempty"`
	} `json:"did"`
	Evidence struct {
		LogChain    string   `json:"log_chain"`    // "intact" | "broken"
		ResourceLog string   `json:"resource_log"` // "not checked"
		SIEM        string   `json:"siem"`         // see siemForCall
		Revoke      []string `json:"revoke"`       // "grant", "instance": only what is still live
	} `json:"evidence"`
	Events []audit.Event `json:"events"`
}

// recentCalls builds the calls from the newest events, and reports whether older ones were left out.
func (s *Server) recentCalls() (calls []CallView, events []audit.Event, truncated bool) {
	limit := s.callReadCap
	if limit <= 0 {
		limit = defaultCallReadCap
	}
	events = s.auditStore.List(limit + 1)
	if len(events) > limit {
		events, truncated = events[len(events)-limit:], true
	}
	return buildCallViews(events), events, truncated
}

func (s *Server) handleCalls(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	q := r.URL.Query()
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > defaultCallReadCap {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 5000")
			return
		}
		limit = n
	}
	all, _, truncated := s.recentCalls()
	calls := []CallView{}
	for _, c := range all {
		if v := q.Get("outcome"); v != "" && c.Outcome != v {
			continue
		}
		if v := q.Get("agent"); v != "" && c.InstanceID != v {
			if in, ok := s.instances.Get(c.InstanceID); !ok || in.Definition != v {
				continue
			}
		}
		if v := q.Get("person"); v != "" && !strings.EqualFold(c.Person, v) {
			continue
		}
		if v := q.Get("resource"); v != "" && !strings.Contains(c.Resource, v) && !(c.Kind == "command" && strings.Contains(c.Action, v)) {
			continue
		}
		if v := q.Get("session"); v != "" && c.SessionID != v {
			continue
		}
		if len(calls) == limit {
			truncated = true
			break
		}
		if in, ok := s.instances.Get(c.InstanceID); ok {
			c.Agent = in.Definition
		}
		calls = append(calls, c)
	}
	s.writeTelemetry(w, r, map[string]any{"calls": calls, "truncated": truncated})
}

func (s *Server) handleCallDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/calls/")
	// One call is read from the whole log, so that it is never shown with part of its record.
	events := s.auditStore.List(0)
	calls := buildCallViews(events)
	i := slices.IndexFunc(calls, func(c CallView) bool { return c.ID == id })
	if i < 0 {
		writeError(w, http.StatusNotFound, "No such call")
		return
	}
	detail := s.callDetail(calls[i], events)
	detail.Evidence.SIEM = s.siemForCall(r.Context(), calls[i].EventIDs)
	s.writeTelemetry(w, r, detail)
}

func (s *Server) callDetail(c CallView, all []audit.Event) CallDetail {
	d := CallDetail{Call: c, Events: []audit.Event{}}
	var issued *audit.Event
	var approval string
	for _, e := range all {
		if !slices.Contains(c.EventIDs, e.EventID) {
			continue
		}
		d.Events = append(d.Events, e)
		if e.IsGrantRecord() {
			record := e
			issued = &record
		}
		approval = firstNonEmpty(approval, e.ApprovalDetail)
	}

	d.Who.Person, d.OnBehalfOf.Person = c.Person, c.Person
	// A workstation event names its enrollment, not an agent instance: that is only a session label.
	d.Who.Identity = "identity record unavailable"
	if c.Kind == "command" {
		d.Who.Identity = "session label only"
	}
	instance, known := s.instances.Get(c.InstanceID)
	if known {
		d.Who.Identity, d.Who.Instance = "instance", instance.ID
		d.Who.Definition, d.Who.Assurance = instance.Definition, instance.Assurance
		// A record stored before tiers has none, which means local.
		d.Who.Tier = cmp.Or(instance.Tier, instances.TierLocal)
	} else if c.Kind == "api" {
		d.Who.Instance = c.InstanceID
	}
	if issued != nil {
		d.OnBehalfOf.Chain = issued.Lineage
	}
	if known {
		for _, host := range s.registry.List() {
			if host.AgentID == instance.Host {
				d.Who.EnrolledTo = firstNonEmpty(host.UserEmail, host.OwnerEmail)
			}
		}
	}

	switch {
	case issued != nil && issued.Decision == "ALLOW":
		d.Allowed.Action, d.Allowed.Resource = issued.CanonicalAction, issued.CanonicalResource
		d.Allowed.PolicyVersion, d.Allowed.GrantID = issued.PolicyVersion, issued.GrantID
		d.Allowed.Expires, d.Allowed.MaxUses = issued.GrantExpires, issued.GrantMaxUses
	case c.Outcome != callRefused && c.Outcome != callPending && c.Outcome != callAuditOnly && c.Outcome != callUnknown:
		d.Allowed.Action, d.Allowed.Resource, d.Allowed.GrantID = c.Action, c.Resource, c.GrantID
	}

	switch {
	case issued != nil && issued.Decision == "DENY", c.Outcome == callRefused, c.Outcome == callAuditOnly:
		d.AuthorizedBy.Policy = "deny"
	case c.Outcome == callPending:
		d.AuthorizedBy.Policy = "approval_required"
	case c.Outcome != callUnknown:
		d.AuthorizedBy.Policy = "allow"
	}
	// Only the control plane's own record names a rule or an approver.
	switch {
	case issued != nil:
		approval = issued.ApprovalDetail
		d.AuthorizedBy.Rule = approval
	case approval != "" && c.Kind == "command":
		d.AuthorizedBy.Rule = "reported by the workstation: " + approval
	}
	if issued != nil && strings.HasPrefix(approval, "access ") {
		if _, by, ok := strings.Cut(approval, ", approved by "); ok && by != "unknown" {
			d.AuthorizedBy.Approver = by
		}
	}

	d.Did.Requested = strings.TrimSpace(c.Action + " " + c.Resource)
	d.Did.Decision, d.Did.ResourceStatus = c.Outcome, c.Status

	d.Evidence.LogChain, d.Evidence.ResourceLog, d.Evidence.SIEM = "broken", "not checked", "not connected"
	if ok, err := s.auditStore.VerifyChain(); ok && err == nil {
		d.Evidence.LogChain = "intact"
	}
	d.Evidence.Revoke = []string{}
	if c.Kind == "api" && c.GrantID != "" && s.grantStillUsable(c, issued) {
		d.Evidence.Revoke = append(d.Evidence.Revoke, "grant")
	}
	if known && s.instances.Usable(instance.ID) {
		d.Evidence.Revoke = append(d.Evidence.Revoke, "instance")
	}
	return d
}

// grantStillUsable reports whether revoking the grant would still stop something.
func (s *Server) grantStillUsable(c CallView, issued *audit.Event) bool {
	if revoked, _ := s.minter.IsGrantRevoked(c.GrantID); revoked || issued == nil || c.RevokedBy != "" {
		return false
	}
	used := c.Outcome == callAllowed || c.Outcome == callFailed
	if used && issued.GrantMaxUses <= 1 {
		return false
	}
	expires, err := time.Parse(time.RFC3339, issued.GrantExpires)
	return err == nil && time.Now().Before(expires)
}
