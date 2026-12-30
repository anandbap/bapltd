package audit

import (
	"strings"
	"testing"
	"time"
)

func TestFormatCEFAndSyslog(t *testing.T) {
	evt := SIEMEvent{
		EventID:   "evt-101",
		Timestamp: time.Now().UTC(),
		Severity:  "CRITICAL",
		EventType: "CANARY_TRIPPED",
		AgentID:   "agent-finance-01",
		SessionID: "sess-99",
		TaskID:    "task-audit",
		Principal: "user:developer",
		Action:    "read_file",
		Resource:  ".bap_canary_token",
		Decision:  "DENY",
		Reason:    "Honeytoken canary tripwire tripped",
		PolicyVer: "v1.1.3",
		TraceID:   "trace-abc",
	}

	cef := FormatCEF(evt)
	if !strings.HasPrefix(cef, "CEF:0|BAP|ControlPlane|1.1.3|CANARY_TRIPPED|CANARY_TRIPPED|10|") {
		t.Fatalf("unexpected CEF header: %s", cef)
	}
	if !strings.Contains(cef, "act=read_file") || !strings.Contains(cef, "res=.bap_canary_token") || !strings.Contains(cef, "outcome=DENY") {
		t.Fatalf("missing required CEF fields: %s", cef)
	}

	syslog := FormatSyslogRFC5424(evt, "controlplane.corp.internal")
	if !strings.HasPrefix(syslog, "<131>1 ") { // priority 131 for CRITICAL
		t.Fatalf("unexpected Syslog priority: %s", syslog)
	}
	if !strings.Contains(syslog, "bap@7712") || !strings.Contains(syslog, "agent_id=\"agent-finance-01\"") {
		t.Fatalf("missing structured Syslog data: %s", syslog)
	}
}

func TestCEFCannotBeForged(t *testing.T) {
	line := FormatCEF(CEFFromEvent(Event{Executable: "a|b", FullCommand: "x\nCEF:0|y outcome=ALLOW", Decision: "deny"}))
	if strings.ContainsAny(line, "\r\n") || strings.Contains(line, "outcome=ALLOW") || !strings.Contains(line, `|a\|b|a\|b|8|`) {
		t.Fatalf("%q", line)
	}
}
