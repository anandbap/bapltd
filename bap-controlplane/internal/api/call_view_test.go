package api

import (
	"fmt"
	"testing"

	"bap-controlplane/internal/audit"
)

func numbered(events ...audit.Event) []audit.Event {
	for i := range events {
		events[i].EventID = fmt.Sprintf("e%d", i+1)
		events[i].Timestamp = fmt.Sprintf("2026-12-30T10:00:%02dZ", i)
	}
	return events
}

var (
	grantIssued   = audit.Event{Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "ALLOW", GrantID: "g1", InstanceID: "i1", SessionID: "s1", UserEmail: "a@x.test", CanonicalAction: "HTTP:GET", CanonicalResource: "/orders/7"}
	grantAdmitted = audit.Event{Source: "resource_authorization", Executable: "resource_authorization", Decision: "ADMITTED", GrantID: "g1", CanonicalAction: "HTTP:GET", CanonicalResource: "/orders/7"}
	useRefused    = audit.Event{Source: "resource_authorization", Executable: "resource_authorization", Decision: "DENIED", GrantID: "g1", Reason: "replayed"}
)

func oneCall(t *testing.T, events ...audit.Event) CallView {
	t.Helper()
	got := buildCallViews(numbered(events...))
	if len(got) != 1 {
		t.Fatalf("want one call, got %+v", got)
	}
	return got[0]
}

func TestIssueUseAndGatewayEventsAreOneCall(t *testing.T) {
	c := oneCall(t, grantIssued,
		audit.Event{Source: "grant_consume", Decision: "CONSUMED", GrantID: "g1"},
		grantAdmitted,
		audit.Event{Source: "bap-gateway-pep", Decision: "allow", GrantID: "g1", ExitCode: 200})
	if c.ID != "g-g1" || c.Outcome != "allowed" || c.Status != 200 || len(c.EventIDs) != 4 || c.Person != "a@x.test" || c.InstanceID != "i1" || c.Kind != "api" {
		t.Fatalf("%+v", c)
	}
}

func TestARefusedGrantIsACall(t *testing.T) {
	c := oneCall(t, audit.Event{Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "DENY", Reason: "no rule", CanonicalAction: "HTTP:GET", CanonicalResource: "/x"})
	if c.ID != "e-e1" || c.Outcome != "refused" || c.Reason != "no rule" {
		t.Fatalf("%+v", c)
	}
}

func TestAnUnusedGrantIsNotAllowed(t *testing.T) {
	if c := oneCall(t, grantIssued); c.Outcome != "granted_unused" {
		t.Fatalf("%+v", c)
	}
}

func TestAReplayKeepsTheFirstOutcome(t *testing.T) {
	c := oneCall(t, grantIssued, grantAdmitted, useRefused)
	if c.Outcome != "allowed" || c.ReplaysRefused != 1 || c.Reason != "" {
		t.Fatalf("%+v", c)
	}
}

func TestAResourceErrorIsAFailedCall(t *testing.T) {
	c := oneCall(t, grantIssued, grantAdmitted, audit.Event{Source: "bap-gateway-pep", Decision: "allow", GrantID: "g1", ExitCode: 502})
	if c.Outcome != "failed" || c.Status != 502 {
		t.Fatalf("%+v", c)
	}
}

func TestAGatewayRefusalWithoutAGrantIsItsOwnCall(t *testing.T) {
	got := buildCallViews(numbered(
		audit.Event{Source: "bap-gateway-pep", Executable: "GET /orders/7", Decision: "deny", Reason: "no grant", ExitCode: 401},
		audit.Event{Source: "bap-gateway-pep", Executable: "GET /orders/7", Decision: "deny", Reason: "no grant", ExitCode: 401}))
	if len(got) != 2 || got[0].Outcome != "refused" || got[0].Action != "HTTP:GET" || got[0].Resource != "/orders/7" || got[0].Status != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestACommandReportedByTwoLayersIsOneCall(t *testing.T) {
	c := oneCall(t,
		audit.Event{Source: "claude-code", ReportingLayer: "hook", SessionID: "s1", FullCommand: "git status", Decision: "ALLOW"},
		audit.Event{Source: "claude-code", ReportingLayer: "broker", SessionID: "s1", FullCommand: "git status", Decision: "ALLOW"})
	if c.Kind != "command" || c.Outcome != "allowed" || len(c.EventIDs) != 2 || c.Action != "git status" || c.SessionID != "s1" {
		t.Fatalf("%+v", c)
	}
}

func TestAuditModeIsNotAllowed(t *testing.T) {
	if c := oneCall(t, audit.Event{Source: "claude-code", SessionID: "s1", FullCommand: "cat .env", Decision: "shadow_deny"}); c.Outcome != "audit_only" {
		t.Fatalf("%+v", c)
	}
}

func TestConversationAndAdminEventsAreNotCalls(t *testing.T) {
	got := buildCallViews(numbered(
		audit.Event{FullCommand: "USER_PROMPT_SUBMITTED"},
		audit.Event{FullCommand: "AGENT_RESPONSE"},
		audit.Event{Source: "controlplane-admin", FullCommand: "policy-settings", Decision: "allowed"},
		audit.Event{Source: audit.GrantSource, Executable: "GRANT_RULES", FullCommand: "grant i1", Decision: "DENY"},
		audit.Event{Source: "intent_governance", FullCommand: "attest", Decision: "ALLOW"},
		audit.Event{Source: "my_history", FullCommand: "read own session s1", Decision: "ALLOW"}))
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}
