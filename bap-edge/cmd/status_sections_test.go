package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/policystore"
)

func TestDashboardURLNeverCarriesToken(t *testing.T) {
	got := dashboardURL("https://cp.example.com/")
	if strings.Contains(got, "token") || got != "https://cp.example.com/dashboard/v3/" {
		t.Fatalf("dashboard URL must not carry a credential: %q", got)
	}
}

func TestDisplayVersionHasOneV(t *testing.T) {
	for in, want := range map[string]string{"v1.15.13": "v1.15.13", "1.15.13": "v1.15.13", "vv1.2.3": "v1.2.3", "": ""} {
		if got := displayVersion(in); got != want {
			t.Errorf("displayVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestClassifyPolicyReportsWhatBrokerWillDo(t *testing.T) {
	now := time.Now()
	st := policystore.PolicyState{Version: 3, LastSync: now.Add(-time.Hour)}
	cases := []struct {
		name       string
		load, cur  error
		wantState  string
		wantUsable bool
	}{
		{"usable", nil, nil, "usable", true},
		{"expired", nil, fmt.Errorf("wrap: %w", policystore.ErrPolicyExpired), "expired", false},
		{"kill", nil, policystore.ErrKillSwitchActive, "kill_switch", false},
		{"tampered", nil, fmt.Errorf("%w: x", policystore.ErrPolicyTampered), "tampered", false},
		{"missing", errors.New("no file"), nil, "missing", false},
	}
	for _, c := range cases {
		f := classifyPolicy(st, c.load, c.cur, now)
		if f.State != c.wantState || f.Usable != c.wantUsable {
			t.Errorf("%s: got state=%s usable=%v", c.name, f.State, f.Usable)
		}
		if f.Detail == "" {
			t.Errorf("%s: detail must explain the state", c.name)
		}
	}
	if f := classifyPolicy(st, nil, policystore.ErrPolicyExpired, now); !strings.Contains(f.Detail, "bapedge login") {
		t.Errorf("expired policy must name the remedy, got %q", f.Detail)
	}
}

func TestProbeIdentityService(t *testing.T) {
	ok := func(string) error { return nil }
	bad := func(string) error { return errors.New("refused") }
	if s := probeIdentityService("", ok); s.State != "not_started" || !strings.Contains(s.Hint, "identity serve") {
		t.Fatalf("empty addr: %+v", s)
	}
	if s := probeIdentityService("127.0.0.1:1", bad); s.State != "stale_address" || !strings.Contains(s.Hint, "identity serve") {
		t.Fatalf("stale addr: %+v", s)
	}
	if s := probeIdentityService("127.0.0.1:1", ok); s.State != "running" {
		t.Fatalf("running: %+v", s)
	}
}

func TestCollectEvidenceCountsLayersAndControls(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	now := time.Now().UTC()
	ts := now.Format(time.RFC3339Nano)
	old := now.Add(-48 * time.Hour).Format(time.RFC3339Nano)
	body := `{"reporting_layer":"broker","decision":"deny","session_id":"s1","timestamp":"` + ts + `","defense_observations":[` +
		`{"layer":3,"decision":"passed","timestamp":"` + ts + `"},{"layer":2,"decision":"DENIED_POLICY","timestamp":"` + ts + `"}]}` + "\n" +
		`{"reporting_layer":"hook","decision":"allow","session_id":"s1","timestamp":"` + old + `"}` + "\n" +
		`{"reporting_layer":"broker","decision":"allow","session_id":"diagnostic-x","timestamp":"` + ts + `"}` + "\n"
	if err := os.WriteFile(log, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	rep := collectEvidence(log, now)
	if rep.Layers["broker"].Count != 1 || rep.Layers["broker"].Block != 1 {
		t.Fatalf("broker evidence wrong (diagnostic must be ignored): %+v", rep.Layers)
	}
	if _, seen := rep.Layers["hook"]; seen {
		t.Fatalf("evidence older than 24h must not count: %+v", rep.Layers)
	}
	if rep.Controls[3].Count != 1 || rep.Controls[2].Block != 1 {
		t.Fatalf("control evidence wrong: %+v", rep.Controls)
	}
	lines := controlLines(rep)
	if !strings.Contains(lines[0], "NOT_OBSERVED") || !strings.Contains(lines[2], "OBSERVED") || strings.Contains(lines[2], "NOT_OBSERVED") {
		t.Fatalf("control lines must only claim what was seen: %v", lines)
	}
}

func TestResolveApproverFindsANameOnAnyOS(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	noUser := func() (*user.User, error) { return nil, errors.New("no account") }
	osUser := func() (*user.User, error) { return &user.User{Username: `DESKTOP\anand`}, nil }
	noHome := func() (string, error) { return "", errors.New("no home") }
	home := func(p string) func() (string, error) { return func() (string, error) { return p, nil } }

	cases := []struct {
		name string
		env  map[string]string
		cur  func() (*user.User, error)
		home func() (string, error)
		want string
	}{
		{"sudo user wins over elevated root", map[string]string{"SUDO_USER": "anand", "USER": "root"}, osUser, noHome, "anand"},
		{"unix USER", map[string]string{"USER": "anand"}, noUser, noHome, "anand"},
		{"windows USERNAME", map[string]string{"USERNAME": "anand"}, noUser, noHome, "anand"},
		{"LOGNAME", map[string]string{"LOGNAME": "anand"}, noUser, noHome, "anand"},
		{"os account when env is empty", nil, osUser, noHome, `DESKTOP\anand`},
		{"home directory when no env or account", nil, noUser, home(`C:\Users\anand`), "anand"},
		{"trailing separator on home", nil, noUser, home("/home/anand/"), "anand"},
		{"spaces made safe for by=", map[string]string{"USERNAME": "Anand K"}, noUser, noHome, "Anand_K"},
		{"nothing found", nil, noUser, noHome, "user-unknown"},
		{"root home is not a name", nil, noUser, home("/"), "user-unknown"},
	}
	for _, c := range cases {
		if got := resolveApprover(env(c.env), c.cur, c.home); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestApprovalReasonNamesWhoMadeTheDecision(t *testing.T) {
	got := approvalReason("approval_approved", "dev@example.com", "req-9")
	for _, want := range []string{"approval_approved", "by=dev@example.com", "method=human_interactive_oob", "req=req-9"} {
		if !strings.Contains(got, want) {
			t.Errorf("approved reason %q missing %q", got, want)
		}
	}
	if p := approvalReason("approval_pending", "dev@example.com", "req-9"); strings.Contains(p, "by=") {
		t.Errorf("a pending request has no decider yet: %q", p)
	}
}

func TestAutoApproveReasonNamesWhoOpenedTheWindowAndWhenItEnds(t *testing.T) {
	until := time.Date(2026, 12, 17, 19, 0, 0, 0, time.UTC)
	on := autoApproveReason(true, "dev@example.com", time.Hour, until)
	for _, want := range []string{"auto_approve_on", "by=dev@example.com", "duration=1h0m0s", "until=2026-12-17T19:00:00Z"} {
		if !strings.Contains(on, want) {
			t.Errorf("window-open reason %q missing %q", on, want)
		}
	}
	if off := autoApproveReason(false, "dev@example.com", 0, time.Time{}); !strings.HasPrefix(off, "auto_approve_off by=dev@example.com") {
		t.Errorf("window-close reason: %q", off)
	}
}

func TestLayerEvidenceLinesAppendCounts(t *testing.T) {
	rep := evidenceReport{Layers: map[string]evidenceSeen{"broker": {Count: 4, Block: 1}}}
	out := layerEvidenceLines(layerStatusLines(map[string]bool{"broker": true}), rep)
	if !strings.Contains(out[3], "4 event(s), 1 blocked") {
		t.Fatalf("broker line missing counts: %q", out[3])
	}
	if strings.Contains(out[0], "event(s)") {
		t.Fatalf("a layer without evidence must not show counts: %q", out[0])
	}
}
