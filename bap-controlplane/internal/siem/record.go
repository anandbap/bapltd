// Package siem delivers the committed audit log to a SIEM.
package siem

import (
	"net/url"
	"strings"

	"bap-controlplane/internal/audit"
)

// Record is all of an audit event that leaves BAP. It is a list of what may be sent: command text,
// arguments, prompts, replies, errors, intent and free-text reasons are not on it.
type Record struct {
	Sequence       int    `json:"sequence"`
	EventID        string `json:"event_id"`
	EventHash      string `json:"event_hash"`
	Time           string `json:"time,omitempty"`
	Source         string `json:"source,omitempty"`
	ReportingLayer string `json:"reporting_layer,omitempty"`
	EvidenceGrade  string `json:"evidence_grade,omitempty"`
	Executable     string `json:"executable,omitempty"`
	Action         string `json:"action,omitempty"`
	Resource       string `json:"resource,omitempty"`
	Decision       string `json:"decision,omitempty"`
	PolicyDecision string `json:"policy_decision,omitempty"`
	Approval       string `json:"approval,omitempty"`
	AgentID        string `json:"agent_id,omitempty"`
	InstanceID     string `json:"instance_id,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	UserID         string `json:"user_id,omitempty"`
	UserEmail      string `json:"user_email,omitempty"`
	SPIFFEID       string `json:"spiffe_id,omitempty"`
	GrantID        string `json:"grant_id,omitempty"`
	PolicyVersion  string `json:"policy_version,omitempty"`
	ExitCode       int    `json:"exit_code,omitempty"`
}

// NewRecord takes from ev, the event at position sequence of the log, what may be sent.
func NewRecord(sequence int, ev audit.Event) Record {
	// Some events name a request in place of a program, so a query string can be there too.
	executable, _, _ := strings.Cut(ev.Executable, "?")
	// A workstation builds a resource from command arguments, so it can be a password or a token in a
	// shape nothing here would recognize. Only the control plane's and a gateway's resources are sent.
	resource := ""
	if ev.CanonicalResource != "" && fromControlPath(ev.Source) {
		resource = bareResource(ev.CanonicalResource)
	}
	return Record{
		Sequence: sequence, EventID: cut(ev.EventID), EventHash: ev.EventHash, Time: cut(ev.Timestamp),
		Source: cut(ev.Source), ReportingLayer: cut(ev.ReportingLayer), EvidenceGrade: cut(ev.EvidenceGrade),
		Executable: cut(executable), Action: cut(ev.CanonicalAction), Resource: cut(resource),
		Decision: cut(ev.Decision), PolicyDecision: cut(ev.PolicyDecision), Approval: cut(ev.Approval),
		AgentID: cut(ev.AgentID), InstanceID: cut(ev.InstanceID), SessionID: cut(ev.SessionID),
		UserID: cut(ev.UserID), UserEmail: cut(ev.UserEmail), SPIFFEID: cut(ev.SPIFFEID),
		GrantID: cut(ev.GrantID), PolicyVersion: cut(ev.PolicyVersion), ExitCode: ev.ExitCode,
	}
}

// fromControlPath reports whether the control plane or a gateway wrote the event. Ingest renames a
// workstation's event that claims one of these sources.
func fromControlPath(source string) bool {
	return strings.HasPrefix(source, "controlplane") || source == "grant_consume" ||
		source == "resource_authorization" || source == "bap-gateway-pep"
}

// bareResource drops the parts of a resource URL that carry credentials.
func bareResource(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return "[unrecordable resource]"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

func cut(value string) string {
	if len(value) > 512 {
		return value[:512] + "[truncated]"
	}
	return value
}
