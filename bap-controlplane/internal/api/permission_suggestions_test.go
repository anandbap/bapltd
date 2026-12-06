package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
)

var sugNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func sugEvent(action, decision, session, user string, ageHours int, reason string) audit.Event {
	return audit.Event{CanonicalAction: action, Decision: decision, SessionID: session, UserEmail: user, Reason: reason,
		FullCommand: "SECRET=hunter2 do-something", Timestamp: sugNow.Add(-time.Duration(ageHours) * time.Hour).Format(time.RFC3339)}
}

func sugTiers() map[string]string {
	return map[string]string{"git-local": "allow", "git-sync": "allow", "git-rewrite": "approve", "git-push": "approve",
		"workspace-edit": "allow", "build-test": "allow", "interpreters": "approve", "network-egress": "approve"}
}

func findSuggestion(out permissionSuggestions, toggle string) *permissionSuggestion {
	for i := range out.Suggestions {
		if out.Suggestions[i].Toggle == toggle {
			return &out.Suggestions[i]
		}
	}
	return nil
}

func TestRepeatedPromptsSuggestLoosening(t *testing.T) {
	var events []audit.Event
	for i := 0; i < 6; i++ {
		events = append(events, sugEvent("git:reset:hard", "pending_approval", fmt.Sprintf("s%d", i%3), fmt.Sprintf("dev%d@x", i%2), i, ""))
	}
	out := buildPermissionSuggestions(events, sugTiers(), sugNow, 7)
	s := findSuggestion(out, "git-rewrite")
	if s == nil || s.Kind != "loosen" || s.Suggest != "allow" || s.Prompts != 6 || s.WouldStopPrompting != 6 || s.Sessions != 3 || s.Users != 2 {
		t.Fatalf("a medium-risk switch with repeated prompts should be offered for loosening: %+v", s)
	}
	for _, u := range out.Usage {
		if strings.Contains(strings.Join(u.Actions, " "), "hunter2") {
			t.Fatal("suggestions must carry action names only, never command lines")
		}
	}
}

func TestHighRiskSwitchesAreReviewedNeverRecommended(t *testing.T) {
	var events []audit.Event
	for i := 0; i < 9; i++ {
		events = append(events, sugEvent("git:push:write", "pending_approval", "s1", "dev@x", i, ""))
		events = append(events, sugEvent("cli:bash:exec", "pending_approval", "s1", "dev@x", i, ""))
	}
	out := buildPermissionSuggestions(events, sugTiers(), sugNow, 7)
	for _, id := range []string{"git-push", "interpreters"} {
		s := findSuggestion(out, id)
		if s == nil || s.Kind != "review" || !strings.Contains(s.Reason, "never recommended") {
			t.Fatalf("%s is high risk and must only be offered for review: %+v", id, s)
		}
	}
}

func TestFewPromptsOldEventsAndDeniedAreNotSuggestions(t *testing.T) {
	var events []audit.Event
	for i := 0; i < 4; i++ {
		events = append(events, sugEvent("git:reset:hard", "pending_approval", "s", "d@x", i, ""))
	}
	for i := 0; i < 10; i++ {
		events = append(events, sugEvent("git:clean:force", "pending_approval", "s", "d@x", 24*10+i, "")) // outside the 7-day window
		events = append(events, sugEvent("git:rm:write", "deny", "s", "d@x", i, "policy"))                  // refused, not a prompt
	}
	if out := buildPermissionSuggestions(events, sugTiers(), sugNow, 7); len(out.Suggestions) != 0 {
		t.Fatalf("below the threshold, outside the window, or refused must not suggest anything: %+v", out.Suggestions)
	}
}

func TestTamperedSessionsSuggestTightening(t *testing.T) {
	events := []audit.Event{
		sugEvent("git:branch:write", "allow", "bad", "d@x", 1, ""),
		sugEvent("fs:file:read", "deny", "bad", "d@x", 1, "credential file access"),
		sugEvent("git:branch:write", "allow", "ok", "e@x", 1, ""),
	}
	out := buildPermissionSuggestions(events, sugTiers(), sugNow, 7)
	s := findSuggestion(out, "git-local")
	if s == nil || s.Kind != "tighten" || s.Suggest != "approve" || s.Sessions != 1 {
		t.Fatalf("an allowed switch used in a session later blocked for credential access should be flagged: %+v", s)
	}
}

func TestPromptsFromFlaggedSessionsCarryACaution(t *testing.T) {
	var events []audit.Event
	for i := 0; i < 6; i++ {
		events = append(events, sugEvent("git:reset:hard", "pending_approval", "bad", "d@x", i, ""))
	}
	events = append(events, sugEvent("net:egress", "deny", "bad", "d@x", 1, "tamper attempt"))
	s := findSuggestion(buildPermissionSuggestions(events, sugTiers(), sugNow, 7), "git-rewrite")
	if s == nil || s.Caution == "" {
		t.Fatalf("a suggestion built on a suspicious session must say so: %+v", s)
	}
}
