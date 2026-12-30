package audit

import (
	"fmt"
	"strings"
	"time"
)

// SIEMEvent represents a security event normalized for SOC ingestion (BAP-722).
type SIEMEvent struct {
	EventID   string    `json:"event_id"`
	Timestamp time.Time `json:"timestamp"`
	Severity  string    `json:"severity"`   // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	EventType string    `json:"event_type"` // e.g. "POLICY_DENIAL", "CANARY_TRIPPED", "BYPASS_ATTEMPT", "STEPUP_ESCALATION"
	AgentID   string    `json:"agent_id"`
	SessionID string    `json:"session_id"`
	TaskID    string    `json:"task_id,omitempty"`
	Principal string    `json:"principal,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Decision  string    `json:"decision"` // "ALLOW", "DENY", "STEPUP"
	Reason    string    `json:"reason"`
	PolicyVer string    `json:"policy_version"`
	TraceID   string    `json:"trace_id,omitempty"`
}

// CEFFromEvent maps a ledger event to the SOC form. Prompt and reply text are not carried.
func CEFFromEvent(ev Event) SIEMEvent {
	severity := "LOW"
	if d := strings.ToLower(ev.Decision); strings.Contains(d, "deny") || strings.Contains(d, "block") || strings.Contains(d, "refus") {
		severity = "HIGH"
	}
	kind, action := ev.Executable, ev.CanonicalAction
	if kind == "" {
		kind = ev.Source
	}
	if action == "" {
		action = ev.FullCommand
	}
	at, _ := time.Parse(time.RFC3339, ev.Timestamp)
	return SIEMEvent{EventID: ev.EventID, Timestamp: at, Severity: severity, EventType: kind, AgentID: ev.AgentID,
		SessionID: ev.SessionID, Principal: ev.UserEmail, Action: action, Resource: ev.CanonicalResource,
		Decision: ev.Decision, Reason: ev.Reason, PolicyVer: ev.PolicyVersion, TraceID: ev.GrantID}
}

// A value must not be able to end its field or its line.
var (
	cefHeader    = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ")
	cefExtension = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`)
)

// FormatCEF converts a SIEMEvent into ArcSight Common Event Format (CEF:0).
func FormatCEF(evt SIEMEvent) string {
	sevInt := 1
	switch strings.ToUpper(evt.Severity) {
	case "LOW":
		sevInt = 3
	case "MEDIUM":
		sevInt = 5
	case "HIGH":
		sevInt = 8
	case "CRITICAL":
		sevInt = 10
	}
	e := cefExtension.Replace
	return fmt.Sprintf("CEF:0|BAP|ControlPlane|1.1.3|%s|%s|%d|suser=%s duser=%s cs1=%s cs1Label=SessionID cs2=%s cs2Label=TaskID cs3=%s cs3Label=TraceID act=%s res=%s outcome=%s externalId=%s rt=%d msg=%s",
		cefHeader.Replace(evt.EventType), cefHeader.Replace(evt.EventType), sevInt,
		e(evt.Principal), e(evt.AgentID), e(evt.SessionID), e(evt.TaskID), e(evt.TraceID),
		e(evt.Action), e(evt.Resource), e(evt.Decision), e(evt.EventID), evt.Timestamp.UnixMilli(), e(evt.Reason))
}

// FormatSyslogRFC5424 formats the security event into standard RFC 5424 Syslog wire format.
func FormatSyslogRFC5424(evt SIEMEvent, hostname string) string {
	if hostname == "" {
		hostname = "bap-controlplane"
	}
	pri := 134 // Facility local0 (16*8) + Severity Info (6) = 134
	if evt.Severity == "CRITICAL" || evt.Severity == "HIGH" {
		pri = 131 // local0 + Error (3) = 131
	}

	ts := evt.Timestamp.Format(time.RFC3339)
	return fmt.Sprintf("<%d>1 %s %s bap-controlplane - %s [bap@7712 session_id=\"%s\" agent_id=\"%s\" task_id=\"%s\" decision=\"%s\" policy_ver=\"%s\"] %s: %s",
		pri,
		ts,
		hostname,
		evt.EventType,
		evt.SessionID,
		evt.AgentID,
		evt.TaskID,
		evt.Decision,
		evt.PolicyVer,
		evt.Action,
		evt.Reason,
	)
}
