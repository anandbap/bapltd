package history

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
)

var t0 = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func row(n int, layer, cmd, decision, policy, approval, reason string) Row {
	return Row{EventID: "e" + string(rune('a'+n)), SessionID: "s1", Source: "claude-code", Layer: layer, Executable: strings.Fields(cmd + " x")[0],
		FullCommand: cmd, Decision: decision, PolicyDecision: policy, Approval: approval, Reason: reason, Time: t0.Add(time.Duration(n) * time.Second)}
}

func find(t *Timeline, attempted string) Entry {
	for _, e := range t.Entries {
		if e.Attempted == attempted {
			return e
		}
	}
	return Entry{}
}

func TestEveryOutcomeIsClassified(t *testing.T) {
	rows := []Row{
		row(0, "broker", "git status", "allow", "allow", "", ""),
		row(1, "broker", "go -C bap-edge test ./...", "allow", "approval_required", "human", ""),
		row(2, "broker", "go -C bap-edge vet ./...", "allow", "approval_required", "session", ""),
		row(3, "broker", "make deploy", "allow", "approval_required", "remembered_rule", ""),
		row(4, "hook", "Read .env", "deny", "deny", "", "credential access"),
		row(5, "broker", "npm publish", "pending_approval", "approval_required", "", "HumanApprovalRequired"),
		row(6, "broker", "rm -rf build", "shadow_deny", "approval_required", "", ""),
		row(7, "hook", "danger-zone: the developer override", "deny", "deny", "", "DANGER ZONE: refused"),
	}
	tl := Build("s1", rows, nil, Options{ShowText: true, Origin: "local"})
	s := tl.Summary
	if s.Actions != 8 || s.Allowed != 4 || s.Prevented != 2 || s.Held != 1 || s.AuditOnly != 1 {
		t.Errorf("counts: %+v", s)
	}
	if s.Approved != 3 || s.ApprovedByHuman != 1 || s.ApprovedBySess != 1 || s.ApprovedByRule != 1 || s.DangerZone != 1 {
		t.Errorf("approvals: %+v", s)
	}
	if s.PolicyAllow != 1 || s.PolicyApproval != 5 || s.PolicyDeny != 2 {
		t.Errorf("what policy wanted: %+v", s)
	}
	if e := find(tl, "git status"); e.BAP != "" || e.Outcome != OutcomeAllowed {
		t.Errorf("plain allow: BAP did not step in: %+v", e)
	}
	if e := find(tl, "rm -rf build"); e.Outcome != OutcomeAuditOnly || e.PolicyDecision != "approval_required" {
		t.Errorf("audit mode keeps what policy wanted: %+v", e)
	}
	if e := find(tl, "danger-zone: the developer override"); !e.Danger || e.Outcome != OutcomePrevented {
		t.Errorf("danger-zone refusal must be visible: %+v", e)
	}
	if s.SteppedInCount != 7 {
		t.Errorf("BAP stepped in on every row but the plain allow, got %d", s.SteppedInCount)
	}
}

func TestOlderRecordsGetInferredPolicyAndSaySo(t *testing.T) {
	tl := Build("s1", []Row{row(0, "broker", "ls", "deny", "", "", "")}, nil, Options{})
	e := tl.Entries[0]
	if e.PolicyDecision != "deny" || !e.PolicyDerived {
		t.Errorf("%+v", e)
	}
	if len(tl.Gaps) == 0 || !strings.Contains(strings.Join(tl.Gaps, " "), "predate policy_decision") {
		t.Errorf("gaps must say what is inferred: %v", tl.Gaps)
	}
}

func TestPromptTextFollowsCaptureAndTheReader(t *testing.T) {
	prompt := Row{EventID: "p", FullCommand: "USER_PROMPT_SUBMITTED", UserPrompt: "my private prompt", Time: t0}
	off := Row{EventID: "q", FullCommand: "USER_PROMPT_SUBMITTED", PromptHash: "h", Time: t0.Add(time.Second)}

	shown := Build("s", []Row{prompt}, nil, Options{ShowText: true})
	if shown.Entries[0].Text != "my private prompt" || shown.PromptCapture != "captured" {
		t.Errorf("owner sees a captured prompt: %+v %q", shown.Entries[0], shown.PromptCapture)
	}
	withheld := Build("s", []Row{prompt}, nil, Options{ShowText: false})
	if withheld.Entries[0].Text != "" || withheld.PromptCapture != "withheld" {
		t.Errorf("a reader who may not see text gets none: %+v", withheld.Entries[0])
	}
	body, _ := json.Marshal(withheld)
	if strings.Contains(string(body), "private prompt") {
		t.Error("withheld text leaked into the JSON")
	}
	none := Build("s", []Row{off}, nil, Options{ShowText: true})
	if none.Entries[0].Text != "" || none.PromptCapture != "not_captured" || none.Entries[0].Captured {
		t.Errorf("capture off: %+v %q", none.Entries[0], none.PromptCapture)
	}
	if !strings.Contains(strings.Join(none.Gaps, " "), "prompt capture was off") {
		t.Errorf("gaps: %v", none.Gaps)
	}
}

func TestDuplicateEventsCountOnce(t *testing.T) {
	r := row(0, "broker", "ls", "allow", "allow", "", "")
	tl := Build("s1", []Row{r, r}, nil, Options{})
	if tl.Summary.Actions != 1 {
		t.Fatalf("%+v", tl.Summary)
	}
}

func approvals() []authz.PendingApproval {
	return []authz.PendingApproval{
		{ID: "req-1", SessionID: "s1", Command: "go -C bap-edge test ./...", Status: "approved", GrantID: "g1", CreatedAt: t0, DecidedAt: t0.Add(5 * time.Second), Reason: "needs approval"},
		{ID: "req-2", SessionID: "s1", Command: "npm publish", Status: "pending", CreatedAt: t0.Add(time.Minute)},
		{ID: "req-3", SessionID: "other", Command: "x", Status: "pending", CreatedAt: t0},
	}
}

func TestApprovalRequestsJoinTheTimelineWithoutCountingAsActions(t *testing.T) {
	extra := ApprovalEntries(approvals(), "s1")
	if len(extra) != 3 {
		t.Fatalf("raised+decided for req-1, raised for req-2, nothing for another session: %d", len(extra))
	}
	tl := Build("s1", []Row{row(0, "broker", "ls", "allow", "allow", "", "")}, extra, Options{})
	if tl.Summary.Actions != 1 {
		t.Errorf("approval requests are context, not attempts: %+v", tl.Summary)
	}
	if p := kinds(Suggest(tl))["pending"]; p.Count != 1 {
		t.Errorf("exactly the unanswered request must be suggested for review: %+v", p)
	}
}

func kinds(sug []Suggestion) map[string]Suggestion {
	m := map[string]Suggestion{}
	for _, s := range sug {
		m[s.Kind] = s
	}
	return m
}

func TestSuggestionsCutFrictionWithoutTouchingPolicy(t *testing.T) {
	rows := []Row{
		row(0, "broker", "go -C bap-edge test -count=1 ./cmd", "allow", "approval_required", "human", ""),
		row(1, "broker", "go -C bap-edge test -count=1 ./internal/authz", "allow", "approval_required", "human", ""),
		row(2, "broker", "cd bap-edge && go test ./...", "deny", "deny", "", "path escapes the workspace"),
		row(3, "broker", "curl http://x", "deny", "deny", "", "network egress denied"),
		row(4, "broker", "curl http://x", "deny", "deny", "", "network egress denied"),
		row(5, "broker", "curl http://x", "deny", "deny", "", "network egress denied"),
		row(6, "hook", "danger-zone: audit mode", "deny", "deny", "", "DANGER ZONE: refused"),
		row(7, "broker", "rm -rf build", "shadow_deny", "deny", "", ""),
	}
	sug := Suggest(Build("s1", rows, nil, Options{}))
	k := kinds(sug)
	if s := k["session_approval"]; s.Count != 2 || !strings.Contains(s.Command, "--session") {
		t.Errorf("repeated approvals of go test should point at --session: %+v", s)
	}
	if s := k["relative_path"]; s.Count < 1 {
		t.Errorf("path trouble: %+v", s)
	}
	if s := k["repeated_denial"]; s.Count != 3 {
		t.Errorf("repeated denial: %+v", s)
	}
	if _, ok := k["danger_zone"]; !ok {
		t.Error("anything that touched the danger zone must be called out")
	}
	if _, ok := k["audit_mode"]; !ok {
		t.Error("audit-mode flags must be called out")
	}
	for _, s := range sug {
		if strings.Contains(s.Command, "authorize") || strings.Contains(s.Command, "dev-override") || strings.Contains(s.Command, "policy set") {
			t.Errorf("a suggestion must never change policy or grant anything: %+v", s)
		}
	}
}

func TestQuietSessionHasNoSuggestions(t *testing.T) {
	tl := Build("s1", []Row{row(0, "broker", "git status", "allow", "allow", "", ""), row(1, "broker", "git log", "allow", "allow", "", "")}, nil, Options{})
	if sug := Suggest(tl); len(sug) != 0 {
		t.Errorf("%+v", sug)
	}
}

func writeAudit(t *testing.T, path string, entries ...audit.AuditEntry) {
	t.Helper()
	for _, e := range entries {
		if err := audit.Log(&e, path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLocalTimelineAndListFromTheAuditLog(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	writeAudit(t, log,
		audit.AuditEntry{SessionID: "sess-1111-aaaa", Source: "claude-code", ReportingLayer: "broker", Executable: "git", FullCommand: "git status", Decision: "allow", PolicyDecision: "allow", Timestamp: t0},
		audit.AuditEntry{SessionID: "sess-1111-aaaa", Source: "claude-code", ReportingLayer: "hook", Executable: "Read", FullCommand: "Read .env", Decision: "deny", PolicyDecision: "deny", Reason: "credential", Timestamp: t0.Add(time.Second)},
		audit.AuditEntry{SessionID: "sess-1111-bbbb", Source: "claude-code", ReportingLayer: "broker", Executable: "ls", FullCommand: "ls", Decision: "allow", Timestamp: t0.Add(time.Hour)},
	)
	// A line that is not JSON must not hide what surrounds it.
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = f.WriteString("not json\n")
	_ = f.Close()

	list, err := ListLocal(log, 10)
	if err != nil || len(list) != 2 || list[0].SessionID != "sess-1111-bbbb" {
		t.Fatalf("newest first: %+v %v", list, err)
	}
	src := LocalSources{AuditLog: log, ZSPDir: filepath.Join(dir, "zsp"), SpoolDir: filepath.Join(dir, "spool")}
	tl, err := BuildLocal(src, "sess-1111-a", Options{ShowText: true})
	if err != nil || tl.SessionID != "sess-1111-aaaa" || tl.Summary.Prevented != 1 || tl.Summary.Allowed != 1 {
		t.Fatalf("prefix lookup: %+v %v", tl, err)
	}
	if _, err := BuildLocal(src, "sess-1111", Options{}); err == nil {
		t.Error("an ambiguous prefix must be refused rather than merge two sessions")
	}
	if tl, _ := BuildLocal(src, "nothing-here", Options{}); len(tl.Entries) != 0 {
		t.Errorf("%+v", tl)
	}
}

func TestSpooledHookEvidenceNotYetInTheLogIsIncluded(t *testing.T) {
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	_ = os.MkdirAll(spool, 0700)
	data, _ := json.Marshal(audit.AuditEntry{EventID: "hook-1", SessionID: "s1", ReportingLayer: "hook", Executable: "Write", FullCommand: "Write x", Decision: "deny", Timestamp: t0})
	_ = os.WriteFile(filepath.Join(spool, "hook-1.json"), data, 0600)
	tl, err := BuildLocal(LocalSources{AuditLog: filepath.Join(dir, "none.jsonl"), SpoolDir: spool, ZSPDir: dir}, "s1", Options{})
	if err != nil || tl.Summary.Prevented != 1 {
		t.Fatalf("%+v %v", tl, err)
	}
}

func TestRenderShowsWhatPolicyWantedWhatHappenedAndWhoApproved(t *testing.T) {
	rows := []Row{
		row(0, "broker", "go -C bap-edge test ./...", "allow", "approval_required", "session", ""),
		row(1, "hook", "Read .env", "deny", "deny", "", "credential access"),
	}
	var out bytes.Buffer
	RenderTimeline(&out, Build("s1", rows, nil, Options{}), true)
	text := out.String()
	for _, want := range []string{"APPROVED", "approved by session", "BLOCKED", "policy: deny", "why: credential access", "Suggestions"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}
