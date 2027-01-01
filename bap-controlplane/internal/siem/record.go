// Package siem delivers the committed audit log to a SIEM.
package siem

import (
	"net/url"
	"regexp"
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
	// A workstation builds a resource from command arguments, so it can be a password or a token in a
	// shape nothing here would recognize. Only the control plane's and a gateway's resources are sent.
	resource := ""
	if ev.CanonicalResource != "" && fromControlPath(ev.Source) {
		resource = bareResource(ev.CanonicalResource)
	}
	return Record{
		Sequence: sequence, EventID: cut(ev.EventID), EventHash: ev.EventHash, Time: cut(ev.Timestamp),
		Source: cut(ev.Source), ReportingLayer: cut(ev.ReportingLayer), EvidenceGrade: cut(ev.EvidenceGrade),
		Executable: cut(bareExecutable(ev.Source, ev.Executable)), Action: cut(ev.CanonicalAction), Resource: cut(resource),
		Decision: cut(ev.Decision), PolicyDecision: oneOf(ev.PolicyDecision, "allow", "approval_required", "deny"),
		Approval: oneOf(ev.Approval, "human", "session", "remembered_rule", "auto_approve"),
		AgentID:  cut(ev.AgentID), InstanceID: cut(ev.InstanceID), SessionID: cut(ev.SessionID),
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

var programName = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// bareExecutable is the program, or for the control plane and a gateway the request named in its
// place. From a workstation only a plain name is sent, without the directory it was run from.
func bareExecutable(source, value string) string {
	if fromControlPath(source) {
		if i := strings.IndexAny(value, "?#"); i >= 0 {
			value = value[:i]
		}
		if strings.Contains(value, "@") {
			return ""
		}
		return value
	}
	name := value[strings.LastIndexAny(value, `/\`)+1:]
	if strings.Contains(value, "://") || !programName.MatchString(name) {
		return ""
	}
	return name
}

// oneOf keeps a value a reporter sends only if it is one BAP knows.
func oneOf(value string, known ...string) string {
	for _, k := range known {
		if strings.EqualFold(value, k) {
			return k
		}
	}
	return ""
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
