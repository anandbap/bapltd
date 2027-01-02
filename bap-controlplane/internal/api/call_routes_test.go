package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
)

func readAs(t *testing.T, s *Server, path string, out any) int {
	t.Helper()
	w := httptest.NewRecorder()
	serveAsAdmin(s, w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code == http.StatusOK && out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v: %s", path, err, w.Body.String())
		}
	}
	return w.Code
}

type callList struct {
	Calls     []CallView `json:"calls"`
	Truncated bool       `json:"truncated"`
}

func ingest(t *testing.T, s *Server, events ...audit.Event) {
	t.Helper()
	if _, err := s.auditStore.Ingest(events); err != nil {
		t.Fatal(err)
	}
}

func TestCallsNeedAViewer(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-calls", true)
	for _, path := range []string{"/api/v1/calls", "/api/v1/calls/g-1"} {
		if w := get(t, s, path); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestCallListFilters(t *testing.T) {
	s := setupTestServer()
	ingest(t, s,
		audit.Event{Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "DENY", InstanceID: "i1", SessionID: "s1", UserEmail: "a@x.test", CanonicalAction: "HTTP:GET", CanonicalResource: "/orders/1"},
		audit.Event{Source: "claude-code", SessionID: "s2", UserEmail: "b@x.test", InstanceID: "i2", FullCommand: "git status", Decision: "ALLOW"})
	for query, want := range map[string]int{"": 2, "?outcome=refused": 1, "?agent=i2": 1, "?person=a@x.test": 1,
		"?resource=/orders": 1, "?session=s2": 1, "?session=none": 0, "?limit=1": 1} {
		var got callList
		if code := readAs(t, s, "/api/v1/calls"+query, &got); code != http.StatusOK || len(got.Calls) != want {
			t.Errorf("%q: %d, %d calls, want %d", query, code, len(got.Calls), want)
		}
	}
}

func TestCallListSaysWhenItIsCutOff(t *testing.T) {
	s := setupTestServer()
	for _, cmd := range []string{"one", "two", "three"} {
		ingest(t, s, audit.Event{Source: "claude-code", SessionID: "s", FullCommand: cmd, Decision: "ALLOW"})
	}
	var got callList
	if readAs(t, s, "/api/v1/calls", &got); got.Truncated {
		t.Fatal("cut off with room to spare")
	}
	s.callReadCap = 2
	if readAs(t, s, "/api/v1/calls", &got); !got.Truncated || len(got.Calls) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestCallDetailAnswersSixQuestions(t *testing.T) {
	g := newGrantRun(t)
	code, body := g.exchange(t, "HTTP:GET", "/orders/7")
	if code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	id := "g-" + grantRecords(g.s)[0].GrantID
	var d CallDetail
	if code := readAs(t, g.s, "/api/v1/calls/"+id, &d); code != http.StatusOK {
		t.Fatalf("detail: %d", code)
	}
	if d.Call.Outcome != "granted_unused" || d.Who.Identity != "instance" || d.Who.Assurance != "process" || d.Who.Tier != "local" || d.OnBehalfOf.Person != "alice@corp.test" {
		t.Fatalf("who: %+v %+v %s", d.Who, d.OnBehalfOf, d.Call.Outcome)
	}
	if d.Allowed.PolicyVersion == "" || d.AuthorizedBy.Rule == "" || d.AuthorizedBy.Policy != "allow" || d.Did.Requested != "HTTP:GET /orders/7" {
		t.Fatalf("authority: %+v %+v %+v", d.Allowed, d.AuthorizedBy, d.Did)
	}
	if d.Evidence.LogChain != "intact" || d.Evidence.SIEM != "not connected" || !slices.Equal(d.Evidence.Revoke, []string{"grant", "instance"}) {
		t.Fatalf("evidence: %+v", d.Evidence)
	}

	token := strings.Split(strings.SplitAfter(body, `"access_token":"`)[1], `"`)[0]
	if _, err := g.s.consumePresentedGrant(token, authz.PresentedRequest{}, "HTTP:GET", "/orders/7", "sess-x", ""); err == nil {
		t.Fatal("a use with no proof was admitted")
	}
	if readAs(t, g.s, "/api/v1/calls/"+id, &d); d.Call.Outcome != "refused" || len(d.Events) < 2 {
		t.Fatalf("after a refused use: %s, %d events", d.Call.Outcome, len(d.Events))
	}
}

func TestCallDetailOfAHookSessionIsALabel(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, audit.Event{EventID: "hook-1", Source: "claude-code", SessionID: "s", InstanceID: "inst-1", FullCommand: "git status", Decision: "ALLOW"})
	var d CallDetail
	if code := readAs(t, s, "/api/v1/calls/e-hook-1", &d); code != http.StatusOK || d.Who.Identity != "session label only" || d.Who.Instance != "" {
		t.Fatalf("%d %+v", code, d.Who)
	}
}

func TestCallDetailOfAnUnknownInstanceSaysSo(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, audit.Event{EventID: "gone-1", Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "DENY", InstanceID: "gone"})
	var d CallDetail
	if code := readAs(t, s, "/api/v1/calls/e-gone-1", &d); code != http.StatusOK || d.Who.Identity != "identity record unavailable" || len(d.Evidence.Revoke) != 0 {
		t.Fatalf("%d %+v %+v", code, d.Who, d.Evidence)
	}
}
