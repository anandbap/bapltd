package api

import (
	"slices"
	"strings"

	"bap-controlplane/internal/audit"
)

// CallView is one call as the console shows it, built from every event about it.
type CallView struct {
	ID             string   `json:"id"` // "g-<grant id>", else "e-<first event id>"
	Time           string   `json:"time"`
	Kind           string   `json:"kind"`            // "api" | "command"
	Agent          string   `json:"agent,omitempty"` // the instance's definition, when it is known
	InstanceID     string   `json:"instance_id,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	Person         string   `json:"person,omitempty"`
	Action         string   `json:"action"`
	Resource       string   `json:"resource,omitempty"`
	Outcome        string   `json:"outcome"`
	Reason         string   `json:"reason,omitempty"`
	GrantID        string   `json:"grant_id,omitempty"`
	Status         int      `json:"resource_status,omitempty"` // the resource's answer
	ReplaysRefused int      `json:"replays_refused,omitempty"`
	Uses           int      `json:"uses,omitempty"` // admitted uses of the grant
	RevokedBy      string   `json:"revoked_by,omitempty"`
	EventIDs       []string `json:"event_ids"`
}

const (
	callAllowed   = "allowed"
	callRefused   = "refused"
	callUnused    = "granted_unused"
	callPending   = "approval_pending"
	callAuditOnly = "audit_only"
	callFailed    = "failed"
	callUnknown   = "unclassified"
)

const gatewaySource = "bap-gateway-pep"

// onGrantPath reports whether the control plane or a gateway wrote the event about a grant. A
// workstation's events never are: ingest renames any that claim one of these sources.
func onGrantPath(e audit.Event) bool {
	return e.IsGrantRecord() || e.IsGrantRevocation() || e.Source == "grant_consume" || e.Source == "resource_authorization" || e.Source == gatewaySource
}

// isCallAction leaves out what is not an action an agent ran: conversation, administration and
// the control plane's own records.
func isCallAction(e audit.Event) bool {
	source := strings.ToLower(e.Source)
	if strings.HasPrefix(source, "controlplane") || source == "control-plane" || source == "my_history" || source == "passkey" ||
		source == "write_approval" || strings.HasSuffix(source, "_governance") {
		return false
	}
	return !isConversationEvent(e) && e.Executable != "user_prompt" && firstNonEmpty(e.FullCommand, e.CanonicalAction, e.Executable) != ""
}

// nameWithheld stands in for a command whose text the telemetry policy did not keep. The part after
// the zero byte keeps two such commands apart, since their text cannot say whether they are one.
func nameWithheld(e audit.Event) audit.Event {
	if e.FullCommand == "" {
		name := firstNonEmpty(strings.TrimSpace(e.CanonicalAction+" "+e.CanonicalResource), e.Executable)
		e.FullCommand = name + " (command text withheld)\x00" + firstNonEmpty(e.DedupKey, e.EventID)
	}
	return e
}

// buildCallViews turns audit events, oldest first, into calls, newest first.
func buildCallViews(events []audit.Event) []CallView {
	grants := map[string][]audit.Event{}
	var grantOrder []string
	sessions := map[string][]audit.Event{}
	var sessionOrder []string
	byID := map[string]audit.Event{}
	for _, e := range events {
		switch {
		case onGrantPath(e):
			key := "g-" + e.GrantID
			if e.GrantID == "" {
				key = "e-" + e.EventID
			}
			if _, seen := grants[key]; !seen {
				grantOrder = append(grantOrder, key)
			}
			grants[key] = append(grants[key], e)
		case isCallAction(e):
			e = nameWithheld(e)
			key := e.SessionID + "\x00" + e.InstanceID
			if _, seen := sessions[key]; !seen {
				sessionOrder = append(sessionOrder, key)
			}
			sessions[key] = append(sessions[key], e)
			byID[e.EventID] = e
		}
	}
	calls := []CallView{}
	for _, key := range grantOrder {
		// A revocation alone says nothing was asked for.
		if !slices.ContainsFunc(grants[key], func(e audit.Event) bool { return !e.IsGrantRevocation() }) {
			continue
		}
		calls = append(calls, grantCall(key, grants[key]))
	}
	for _, key := range sessionOrder {
		for _, rec := range summarizeSessionCalls(sessions[key]).Calls {
			if len(rec.EventIDs) > 0 {
				calls = append(calls, commandCall(rec, byID))
			}
		}
	}
	slices.SortStableFunc(calls, func(a, b CallView) int { return parseEventTime(b.Time).Compare(parseEventTime(a.Time)) })
	return calls
}

func grantCall(id string, events []audit.Event) CallView {
	c := CallView{ID: id, Kind: "api", Time: events[0].Timestamp, GrantID: events[0].GrantID}
	var issued, refusedIssue, used, shadow bool
	var issueReason, useReason string
	var controlRefusals, gatewayRefusals int
	uses := map[string]int{} // by source: each reports a use once
	// The grant record is the control plane's own account of who asked for what, so it goes first.
	ordered := slices.Clone(events)
	slices.SortStableFunc(ordered, func(a, b audit.Event) int {
		if a.IsGrantRecord() == b.IsGrantRecord() {
			return 0
		}
		if a.IsGrantRecord() {
			return -1
		}
		return 1
	})
	for _, e := range ordered {
		c.EventIDs = append(c.EventIDs, e.EventID)
		if e.IsGrantRevocation() {
			c.RevokedBy = e.UserEmail
			continue
		}
		action, resource := e.CanonicalAction, e.CanonicalResource
		if method, path, ok := strings.Cut(e.Executable, " "); ok && e.Source == gatewaySource {
			action = firstNonEmpty(action, "HTTP:"+method)
			resource = firstNonEmpty(resource, path)
		}
		c.Action = firstNonEmpty(c.Action, action)
		c.Resource = firstNonEmpty(c.Resource, resource)
		// Only the grant record's person is one the agent acts for: the others repeat the grant's
		// claims, which name whoever the machine is enrolled to.
		if e.IsGrantRecord() {
			c.Person = e.UserEmail
		}
		c.SessionID = firstNonEmpty(c.SessionID, e.SessionID)
		c.InstanceID = firstNonEmpty(c.InstanceID, e.InstanceID, e.SPIFFEID)
		shadow = shadow || isShadowDecision(e.Decision)
		switch {
		case e.IsGrantRecord():
			if isDenyDecision(e.Decision) {
				refusedIssue, issueReason = true, e.Reason
			} else {
				issued = true
			}
		case isDenyDecision(e.Decision):
			useReason = firstNonEmpty(useReason, e.Reason)
			if e.Source == gatewaySource {
				gatewayRefusals++
			} else {
				controlRefusals++
			}
		default:
			used = true
			// A gateway's exit code is the resource's HTTP status. The worst one is kept.
			uses[e.Source]++
			if e.Source == gatewaySource {
				c.Status = max(c.Status, e.ExitCode)
			}
		}
	}
	switch {
	case shadow:
		c.Outcome = callAuditOnly
	case used && c.Status >= 400:
		c.Outcome = callFailed
	case used:
		c.Outcome = callAllowed
	case refusedIssue:
		c.Outcome, c.Reason = callRefused, issueReason
	case controlRefusals+gatewayRefusals > 0:
		c.Outcome, c.Reason = callRefused, useReason
	case issued:
		c.Outcome = callUnused
	default:
		c.Outcome = callUnknown
	}
	for _, n := range uses {
		c.Uses = max(c.Uses, n)
	}
	if used {
		// One refused attempt is reported by both the gateway and the control plane.
		c.ReplaysRefused = max(controlRefusals, gatewayRefusals)
	}
	return c
}

func commandCall(rec CallRecord, byID map[string]audit.Event) CallView {
	c := CallView{ID: "e-" + rec.EventIDs[0], Kind: "command", Time: rec.Timestamp, Action: rec.Action,
		Resource: rec.CanonicalResource, Reason: rec.Reason, GrantID: rec.GrantID, EventIDs: rec.EventIDs}
	c.Action, _, _ = strings.Cut(c.Action, "\x00")
	for _, id := range rec.EventIDs {
		e := byID[id]
		c.InstanceID = firstNonEmpty(c.InstanceID, e.InstanceID)
		c.SessionID = firstNonEmpty(c.SessionID, e.SessionID)
		c.Person = firstNonEmpty(c.Person, e.UserEmail)
	}
	switch rec.Outcome {
	case outcomeBlocked:
		c.Outcome = callRefused
	case outcomePending:
		c.Outcome = callPending
	case outcomeUnclassified:
		c.Outcome = callUnknown
	default:
		switch {
		case rec.PolicyDecision == "deny":
			c.Outcome = callAuditOnly
		case rec.Outcome == outcomeFailed:
			c.Outcome = callFailed
		default:
			c.Outcome = callAllowed
		}
	}
	return c
}
