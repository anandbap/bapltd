package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/writeapproval"
)

func TestHomeNeedsMeCountsEveryWaitingThing(t *testing.T) {
	s := setupTestServer()
	count := func() int {
		t.Helper()
		var got struct {
			NeedsMe homeList `json:"needs_me"`
		}
		if code := readAs(t, s, "/api/v1/home", &got); code != http.StatusOK || len(got.NeedsMe.Items) != min(got.NeedsMe.Count, 5) {
			t.Fatalf("home: %d, %+v", code, got.NeedsMe)
		}
		return got.NeedsMe.Count
	}
	if n := count(); n != 0 {
		t.Fatalf("an empty server waits for %d things", n)
	}
	if _, err := s.writeApprovals.Open(writeapproval.Operation{Subject: "u", InstanceID: "i", SessionID: "s", Action: "refund",
		Resource: "orders/1", Digest: "sha256:" + strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("a waiting call approval: %d", n)
	}
	if _, err := s.policyStore.RequestAgentApproval(policy.RoleCaller{Name: "claude", Fingerprint: "v1", Host: "wkstn-1"}, "claude"); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("a waiting agent program: %d", n)
	}
	if _, err := s.access.Open(access.Request{InstanceID: "i", Action: "GET", Resource: "/orders/1", Purpose: "look"}); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 3 {
		t.Fatalf("a waiting access request: %d", n)
	}
}

type homeAnswer struct {
	Steps     []HomeStep `json:"steps"`
	Truncated bool       `json:"truncated"`
}

func readHome(t *testing.T, s *Server) homeAnswer {
	t.Helper()
	var got homeAnswer
	if code := readAs(t, s, "/api/v1/home", &got); code != http.StatusOK || len(got.Steps) != 6 {
		t.Fatalf("home: %d, %d steps", code, len(got.Steps))
	}
	return got
}

func (a homeAnswer) count(t *testing.T, step int, label string) *int {
	t.Helper()
	for _, c := range a.Steps[step-1].Counts {
		if c.Label == label {
			return c.N
		}
	}
	t.Fatalf("step %d has no %q", step, label)
	return nil
}

func TestHomeNeedsAnAdministratorOrViewer(t *testing.T) {
	s, _, _ := rolesServer(t)
	if w := call(s, "GET", "/api/v1/home", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
	code, body := as(s, cookieFor(s, roleViewer), "GET", "/api/v1/home", nil)
	if code != http.StatusOK || strings.Contains(body, "discovery") || strings.Contains(body, "fresh scan") {
		t.Fatalf("viewer: %d %s", code, body)
	}
}

func TestAnEmptyServerClaimsNothing(t *testing.T) {
	got := readHome(t, setupTestServer())
	for _, step := range got.Steps {
		for _, c := range step.Counts {
			if c.N != nil && *c.N != 0 {
				t.Errorf("step %d %q: %d", step.Number, c.Label, *c.N)
			}
		}
	}
	if len(got.Steps[2].Counts) != 0 || !slices.Contains(got.Steps[5].Missing, "SIEM is not connected.") {
		t.Fatalf("%+v %+v", got.Steps[2], got.Steps[5])
	}
}

func TestHomeCountsComeFromTheLog(t *testing.T) {
	g := newGrantRun(t)
	if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	if _, err := g.s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	if code, body := g.exchange(t, "HTTP:GET", "/orders/8"); code == http.StatusOK {
		t.Fatalf("issued: %s", body)
	}
	got := readHome(t, g.s)
	for label, step := range map[string]int{"recent calls allowed": 4, "recent calls refused": 4, "recent grants issued": 5} {
		if n := got.count(t, step, label); n == nil || *n != 1 {
			raw, _ := json.Marshal(got)
			t.Fatalf("%s: %s", label, raw)
		}
	}
}

func TestAnUnreadableInventoryIsUnknownNotZero(t *testing.T) {
	s := setupTestServer()
	s.inventoryErr = errors.New("unreadable")
	got := readHome(t, s)
	for _, label := range []string{"machines with a fresh scan", "open discovery findings"} {
		if n := got.count(t, 1, label); n != nil {
			t.Errorf("%s: %d", label, *n)
		}
	}
}

func TestHomeSaysWhenOlderEventsAreLeftOut(t *testing.T) {
	s := setupTestServer()
	ingest(t, s,
		audit.Event{Source: "claude-code", SessionID: "s1", FullCommand: "git status", Decision: "ALLOW"},
		audit.Event{Source: "claude-code", SessionID: "s2", FullCommand: "git log", Decision: "ALLOW"})
	s.callReadCap = 1
	if !readHome(t, s).Truncated {
		t.Fatal("older events were left out without saying so")
	}
}

func TestHomeStepsDoNotCallBuiltWorkNotBuilt(t *testing.T) {
	raw, err := json.Marshal(homeSteps(homeFacts{}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Not built") {
		t.Fatalf("%s", raw)
	}
}

func TestABrokenChainIsSaid(t *testing.T) {
	steps := homeSteps(homeFacts{chainIntact: false})
	if !slices.Contains(steps[5].Missing, "The log chain is broken.") {
		t.Fatalf("%+v", steps[5])
	}
}
