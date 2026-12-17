package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/history"
)

func historyLog(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BAP_ZSP_DIR", filepath.Join(dir, "zsp"))
	log := filepath.Join(dir, "audit.jsonl")
	base := time.Now().UTC().Add(-time.Hour)
	for i, e := range []audit.AuditEntry{
		{SessionID: "sess-1111aaaa", Source: "claude-code", ReportingLayer: "broker", Executable: "go", FullCommand: "go -C bap-edge test -count=1 ./cmd", Decision: "allow", PolicyDecision: "approval_required", Approval: "human"},
		{SessionID: "sess-1111aaaa", Source: "claude-code", ReportingLayer: "broker", Executable: "go", FullCommand: "go -C bap-edge test -count=1 ./internal/authz", Decision: "allow", PolicyDecision: "approval_required", Approval: "human"},
		{SessionID: "sess-1111aaaa", Source: "claude-code", ReportingLayer: "hook", Executable: "Read", FullCommand: "Read .env", Decision: "deny", PolicyDecision: "deny", Reason: "credential access"},
		{SessionID: "sess-1111bbbb", Source: "claude-code", ReportingLayer: "broker", Executable: "ls", FullCommand: "ls", Decision: "allow", PolicyDecision: "allow"},
	} {
		e.Timestamp = base.Add(time.Duration(i) * time.Minute)
		if err := audit.Log(&e, log); err != nil {
			t.Fatal(err)
		}
	}
	return log
}

func TestHistoryListsSessionsOffline(t *testing.T) {
	log := historyLog(t)
	var out bytes.Buffer
	if err := runHistory([]string{"--audit-log", log}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "sess-1111aaaa") || !strings.Contains(text, "sess-1111bbbb") || !strings.Contains(text, "bapedge history <session-id>") {
		t.Errorf("list:\n%s", text)
	}
	if strings.Index(text, "sess-1111bbbb") > strings.Index(text, "sess-1111aaaa") {
		t.Errorf("newest session first:\n%s", text)
	}
}

func TestHistoryShowsTheTimelineWithSuggestionsFooter(t *testing.T) {
	log := historyLog(t)
	var out bytes.Buffer
	if err := runHistory([]string{"sess-1111a", "--audit-log", log}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"Session sess-1111aaaa", "3 actions", "BLOCKED", "Read .env", "approved by human", "policy: deny", "Suggestions", "--session"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
	// Advice only: the output must never tell anyone to mint or widen authority itself.
	for _, bad := range []string{"zsp authorize", "dev-override on"} {
		if strings.Contains(text, bad) {
			t.Errorf("suggestions must not recommend %q", bad)
		}
	}

	out.Reset()
	if err := runHistory([]string{"sess-1111a", "--no-suggest", "--audit-log", log}, &out); err != nil || strings.Contains(out.String(), "Suggestions") {
		t.Errorf("--no-suggest: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runHistory([]string{"--suggest", "sess-1111a", "--audit-log", log}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "BLOCKED") || !strings.Contains(out.String(), "Suggestions") {
		t.Errorf("--suggest shows only the advice:\n%s", out.String())
	}
}

func TestHistoryJSONCarriesTimelineAndSuggestions(t *testing.T) {
	log := historyLog(t)
	var out bytes.Buffer
	if err := runHistory([]string{"sess-1111bbbb", "--json", "--audit-log", log}, &out); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Timeline    history.Timeline     `json:"timeline"`
		Suggestions []history.Suggestion `json:"suggestions"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Timeline.SessionID != "sess-1111bbbb" || got.Timeline.Summary.Allowed != 1 {
		t.Fatalf("%v %s", err, out.String())
	}
}

func TestHistoryRefusesAnAmbiguousPrefixAndAnUnknownSessionOffline(t *testing.T) {
	log := historyLog(t)
	var out bytes.Buffer
	if err := runHistory([]string{"sess-1111", "--audit-log", log}, &out); err == nil {
		t.Error("two sessions share the prefix")
	}
	t.Setenv("BAP_STATE_DIR", t.TempDir()) // not enrolled
	if err := runHistory([]string{"no-such-session", "--audit-log", log}, &out); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Errorf("an unknown session with no control plane to ask: %v", err)
	}
	if err := runHistory([]string{"--remote"}, &out); err == nil || !strings.Contains(err.Error(), "administrators") {
		t.Errorf("a machine must not list every session: %v", err)
	}
}

func TestHistoryFetchesAnOwnSessionFromTheControlPlane(t *testing.T) {
	remote := history.Build("sess-remote", []history.Row{{EventID: "e1", FullCommand: "git status", Decision: "allow", PolicyDecision: "allow", Time: time.Now()}}, nil, history.Options{Origin: "control-plane"})
	body, _ := json.Marshal(remote)
	var asked string
	saved := historyRemoteCall
	t.Cleanup(func() { historyRemoteCall = saved })
	historyRemoteCall = func(c *StoredCredentials, method, path string, _ []byte) (int, []byte, error) {
		asked = method + " " + path
		return 200, body, nil
	}
	tl, err := fetchRemoteTimeline(&StoredCredentials{ServerURL: "https://cp.example", SessionToken: "t"}, "sess-remote")
	if err != nil || tl.Summary.Allowed != 1 || tl.Origin != "control-plane" {
		t.Fatalf("%+v %v", tl, err)
	}
	if asked != "GET /api/v1/sessions/history?session_id=sess-remote" {
		t.Errorf("asked %q", asked)
	}
	historyRemoteCall = func(*StoredCredentials, string, string, []byte) (int, []byte, error) { return 404, nil, nil }
	if _, err := fetchRemoteTimeline(&StoredCredentials{}, "sess-other"); err == nil || !strings.Contains(err.Error(), "belongs to this machine") {
		t.Errorf("another machine's session: %v", err)
	}
}
