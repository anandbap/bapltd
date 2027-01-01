package siem

import (
	"encoding/json"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
)

func TestRecordCarriesNoSensitiveContent(t *testing.T) {
	const s = "SECRET"
	raw, err := json.Marshal(NewRecord(1, audit.Event{
		Source:      "resource_authorization",
		FullCommand: s, Arguments: s, UserPrompt: s, AgentResponse: s, ErrorMessage: s, Reason: s,
		ApprovalDetail: s, PrimaryIntent: s, SecondaryIntents: []string{s}, LineageTree: s,
		ProcessTree: []string{s}, CallerBinary: s,
		CanonicalResource: "https://u:" + s + "@h/a?k=" + s + "#" + s,
		Executable:        "GET /a?k=" + s,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), s) {
		t.Fatalf("%s", raw)
	}
}

func TestRecordSendsNoWorkstationResource(t *testing.T) {
	for _, resource := range []string{"db://redis://:SECRET@host", "file://sk-live-SECRET", "https://hooks.example/SECRET"} {
		if r := NewRecord(1, audit.Event{Source: "claude-code", CanonicalResource: resource}); r.Resource != "" {
			t.Errorf("%q sent as %q", resource, r.Resource)
		}
	}
	r := NewRecord(1, audit.Event{Source: "bap-gateway-pep", CanonicalResource: "/orders/1?k=v"})
	if r.Resource != "/orders/1" {
		t.Fatalf("%q", r.Resource)
	}
}

func TestRecordSendsOnlyAPlainProgramName(t *testing.T) {
	for value, want := range map[string]string{
		"git": "git", "/usr/bin/git": "git", `C:\Program Files\Git\git.exe`: "git.exe", "mcp__x__y": "mcp__x__y",
		"https://h/SECRET": "", "TOKEN=SECRET": "", "u:SECRET@h": "", "curl -H SECRET": "",
	} {
		if got := NewRecord(1, audit.Event{Source: "claude-code", Executable: value}).Executable; got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
	for value, want := range map[string]string{"GET /a#SECRET": "GET /a", "GET //u:SECRET@h/a": ""} {
		if got := NewRecord(1, audit.Event{Source: "bap-gateway-pep", Executable: value}).Executable; got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}

func TestRecordSendsOnlyKnownApprovalValues(t *testing.T) {
	r := NewRecord(1, audit.Event{Approval: "human", PolicyDecision: "DENY"})
	if r.Approval != "human" || r.PolicyDecision != "deny" {
		t.Fatalf("%+v", r)
	}
	if r := NewRecord(1, audit.Event{Approval: "SECRET", PolicyDecision: "SECRET"}); r.Approval != "" || r.PolicyDecision != "" {
		t.Fatalf("%+v", r)
	}
}

func TestRecordKeepsIdentity(t *testing.T) {
	r := NewRecord(7, audit.Event{EventID: "e", EventHash: "h", UserEmail: "a@x.test", GrantID: "g", Decision: "DENY",
		AgentID: strings.Repeat("a", 600)})
	if r.Sequence != 7 || r.EventID != "e" || r.EventHash != "h" || r.UserEmail != "a@x.test" || r.GrantID != "g" || r.Decision != "DENY" {
		t.Fatalf("%+v", r)
	}
	if r.AgentID != strings.Repeat("a", 512)+"[truncated]" {
		t.Fatalf("not cut: %d bytes", len(r.AgentID))
	}
}

func TestFollows(t *testing.T) {
	events, err := audit.NewStore().IngestAccepted([]audit.Event{{FullCommand: "one"}, {FullCommand: "two"}})
	if err != nil {
		t.Fatal(err)
	}
	if !audit.Follows("", events[0]) || !audit.Follows(events[0].EventHash, events[1]) {
		t.Fatal("the chain was not followed")
	}
	events[1].FullCommand = "changed"
	if audit.Follows(events[0].EventHash, events[1]) {
		t.Fatal("a changed event was accepted")
	}
}
