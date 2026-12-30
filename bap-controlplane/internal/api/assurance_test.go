package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/assurance"
	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

type assuranceReport struct {
	Release      string             `json:"release"`
	LogChain     string             `json:"log_chain"`
	Requirements []assurance.Status `json:"requirements"`
	Runs         []runSummary       `json:"runs"`
}

func readAssurance(t *testing.T, s *Server) assuranceReport {
	t.Helper()
	var got assuranceReport
	if code := readAs(t, s, "/api/v1/assurance", &got); code != http.StatusOK {
		t.Fatalf("assurance: %d", code)
	}
	return got
}

func (r assuranceReport) state(t *testing.T, requirement, check string) (string, string) {
	t.Helper()
	for _, q := range r.Requirements {
		if q.ID != requirement {
			continue
		}
		for _, c := range q.Checks {
			if c.ID == check {
				return q.State, c.State
			}
		}
	}
	t.Fatalf("no check %s %s", requirement, check)
	return "", ""
}

func postRun(t *testing.T, s *Server, results ...assurance.Result) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(assurance.Run{Script: "test", Release: releaseID(), Rig: "test rig", Results: results})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	serveAsAdmin(s, w, httptest.NewRequest(http.MethodPost, "/api/v1/assurance/runs", strings.NewReader(string(body))))
	return w
}

var logStart = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

// issuedGrant is the control plane's record of a grant that lasts for the given time.
func issuedGrant(grant, instance string, lasts time.Duration, lineage ...string) audit.Event {
	return audit.Event{EventID: "issue-" + grant, Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "ALLOW",
		GrantID: grant, InstanceID: instance, CanonicalAction: "orders.read", CanonicalResource: "/orders/1001",
		Timestamp: logStart.Format(time.RFC3339Nano), GrantExpires: logStart.Add(lasts).Format(time.RFC3339), Lineage: lineage}
}

func use(grant, decision string) audit.Event {
	return audit.Event{EventID: decision + "-" + grant, Source: "resource_authorization", Executable: "resource_authorization",
		Decision: decision, GrantID: grant, Timestamp: logStart.Add(time.Second).Format(time.RFC3339Nano)}
}

func revocation(grant string) audit.Event {
	return audit.Event{EventID: "revoke-" + grant, Source: "controlplane-admin", Executable: "grant.revoke", Decision: "revoked",
		GrantID: grant, Timestamp: logStart.Add(time.Second).Format(time.RFC3339Nano)}
}

func TestEachExpectationNeedsItsEvidence(t *testing.T) {
	short := 4 * time.Minute
	refusal := audit.Event{EventID: "deny", Source: audit.GrantSource, Executable: audit.GrantExecutable, Decision: "DENY",
		InstanceID: "i1", CanonicalAction: "orders.refund", CanonicalResource: "/orders/1001"}
	asked := assurance.Evidence{InstanceID: "i1", Action: "orders.refund", Resource: "/orders/1001"}
	otherAsked := assurance.Evidence{InstanceID: "i2", Action: "orders.refund", Resource: "/orders/1001"}
	g1 := []assurance.Evidence{{GrantID: "g1"}}
	two := []assurance.Evidence{{GrantID: "g1", InstanceID: "i1"}, {GrantID: "g2", InstanceID: "i2"}}
	for _, c := range []struct {
		name     string
		expect   string
		events   []audit.Event
		evidence []assurance.Evidence
		want     bool
	}{
		{"two agents", "grant_issued", []audit.Event{issuedGrant("g1", "i1", short), issuedGrant("g2", "i2", short)}, two, true},
		{"one agent twice", "grant_issued", []audit.Event{issuedGrant("g1", "i1", short)}, []assurance.Evidence{two[0], two[0]}, false},
		{"another agent's grant", "grant_issued", []audit.Event{issuedGrant("g1", "i9", short), issuedGrant("g2", "i2", short)}, two, false},
		{"refused", "grant_refused", []audit.Event{refusal}, []assurance.Evidence{asked}, true},
		{"refused for another agent", "grant_refused", []audit.Event{refusal}, []assurance.Evidence{otherAsked}, false},
		{"used", "grant_used", []audit.Event{issuedGrant("g1", "i1", short), use("g1", "ADMITTED")}, g1, true},
		{"never used", "grant_used", []audit.Event{issuedGrant("g1", "i1", short)}, g1, false},
		{"use refused", "use_refused", []audit.Event{issuedGrant("g1", "i1", short), use("g1", "DENIED")}, g1, true},
		{"use admitted", "use_refused", []audit.Event{issuedGrant("g1", "i1", short), use("g1", "ADMITTED")}, g1, false},
		{"five minutes", "grant_short", []audit.Event{issuedGrant("g1", "i1", 5*time.Minute)}, g1, true},
		{"thirty minutes", "grant_short", []audit.Event{issuedGrant("g1", "i1", 30*time.Minute)}, g1, false},
		{"three hops", "delegated_used", []audit.Event{issuedGrant("g1", "i4", short, "i1", "i2", "i3", "i4"), use("g1", "ADMITTED")}, g1, true},
		{"two hops", "delegated_used", []audit.Event{issuedGrant("g1", "i3", short, "i1", "i2", "i3"), use("g1", "ADMITTED")}, g1, false},
		{"child ends first", "expiry_narrowed", []audit.Event{issuedGrant("c", "i2", short), issuedGrant("p", "i1", 5*time.Minute)},
			[]assurance.Evidence{{GrantID: "c"}, {GrantID: "p"}}, true},
		{"child outlives", "expiry_narrowed", []audit.Event{issuedGrant("c", "i2", time.Hour), issuedGrant("p", "i1", short)},
			[]assurance.Evidence{{GrantID: "c"}, {GrantID: "p"}}, false},
		{"revoked, then refused", "revoked_then_refused", []audit.Event{issuedGrant("g1", "i1", short), revocation("g1"), use("g1", "DENIED")}, g1, true},
		{"refused before the revocation", "revoked_then_refused", []audit.Event{issuedGrant("g1", "i1", short), use("g1", "DENIED"), revocation("g1")}, g1, false},
		{"used before the revocation", "revoked_then_refused",
			[]audit.Event{issuedGrant("g1", "i1", short), use("g1", "ADMITTED"), revocation("g1"), use("g1", "DENIED")}, g1, false},
		{"no evidence", "grant_used", []audit.Event{issuedGrant("g1", "i1", short), use("g1", "ADMITTED")}, nil, false},
	} {
		got := newLogIndex(c.events, true).Confirms(c.expect, assurance.Result{Evidence: c.evidence})
		if got != c.want {
			t.Errorf("%s (%s): %v", c.name, c.expect, got)
		}
	}
}

func TestPostingARunNeedsAnAdministrator(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-assurance", true)
	if w := authSurfaceRequest(s, http.MethodPost, "/api/v1/assurance/runs", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("post: %d", w.Code)
	}
	if w := authSurfaceRequest(s, http.MethodGet, "/api/v1/assurance", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("read: %d", w.Code)
	}
}

func TestAViewerCanReadAssuranceButNotRecordARun(t *testing.T) {
	t.Setenv("BAP_ADMIN_GROUPS", "platform")
	t.Setenv("BAP_VIEWER_GROUPS", "auditors")
	s := durableFixture(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	cookie := &http.Cookie{Name: adminSessionCookie, Value: s.seal("admin-session",
		adminSession{Email: "viewer@example.test", Role: roleViewer, Exp: time.Now().Add(time.Hour).Unix()})}
	if w := serve(s, http.MethodGet, "/api/v1/assurance", nil, cookie); w.Code != http.StatusOK {
		t.Errorf("read: %d %s", w.Code, w.Body)
	}
	if w := serve(s, http.MethodPost, "/api/v1/assurance/runs", nil, cookie); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Errorf("record: %d %s", w.Code, w.Body)
	}
}

func TestAPassTheLogShowsIsVerified(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, issuedGrant("g1", "i1", 4*time.Minute))
	if w := postRun(t, s, assurance.Result{Check: "grant-expires-within-5m", Passed: true, Evidence: []assurance.Evidence{{GrantID: "g1"}}}); w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got := readAssurance(t, s)
	if requirement, check := got.state(t, "R3", "grant-expires-within-5m"); requirement != assurance.PartlyVerified || check != assurance.CheckVerified {
		t.Fatalf("R3 %s, check %s", requirement, check)
	}
	if got.LogChain != "intact" || len(got.Runs) != 1 || got.Runs[0].Passed != 1 || got.Runs[0].By != "admin token" {
		t.Fatalf("%+v", got)
	}
}

func TestAPassTheLogDoesNotShowIsNotConfirmed(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, issuedGrant("g1", "i1", 4*time.Minute))
	evidence := []assurance.Evidence{{GrantID: "g1"}}
	postRun(t, s,
		assurance.Result{Check: "grant-expires-within-5m", Passed: true, Evidence: evidence},
		assurance.Result{Check: "replayed-grant-refused", Passed: true, Evidence: evidence})
	got := readAssurance(t, s)
	if requirement, check := got.state(t, "R4", "replayed-grant-refused"); requirement != assurance.Failing || check != assurance.CheckUnconfirmed {
		t.Fatalf("R4 %s, check %s", requirement, check)
	}
}

func TestARunCitingNothingHereIsATestPass(t *testing.T) {
	s := setupTestServer()
	postRun(t, s, assurance.Result{Check: "grant-expires-within-5m", Passed: true, Evidence: []assurance.Evidence{{GrantID: "elsewhere"}}})
	if _, check := readAssurance(t, s).state(t, "R3", "grant-expires-within-5m"); check != assurance.CheckTestPassed {
		t.Fatalf("%s", check)
	}
}

func TestAnUnknownCheckIsRefused(t *testing.T) {
	s := setupTestServer()
	for _, check := range []string{"made-up", "live-facts"} { // the second is a gap: nothing runs it
		if w := postRun(t, s, assurance.Result{Check: check, Passed: true}); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", check, w.Code)
		}
	}
	if w := postRun(t, s); w.Code != http.StatusBadRequest {
		t.Errorf("no results: %d", w.Code)
	}
}

func TestAnAssuranceRunIsNotACall(t *testing.T) {
	s := setupTestServer()
	postRun(t, s, assurance.Result{Check: "direct-call-refused", Passed: true})
	var got callList
	if readAs(t, s, "/api/v1/calls", &got); len(got.Calls) != 0 {
		t.Fatalf("%+v", got.Calls)
	}
}

func TestAWorkstationCannotRecordARun(t *testing.T) {
	g := newGrantRun(t)
	body := `[{"source":"controlplane-assurance","executable":"verification.run","reason":"{\"release\":\"` + releaseID() +
		`\",\"results\":[{\"check\":\"direct-call-refused\",\"passed\":true}]}"}]`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/audit/ingest", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+g.cred)
	proveHost(t, r, g.hostKey, g.cred)
	w := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK && w.Code != http.StatusAccepted && w.Code != http.StatusCreated {
		t.Fatalf("ingest: %d %s", w.Code, w.Body)
	}
	if _, check := readAssurance(t, g.s).state(t, "R7", "direct-call-refused"); check != assurance.CheckNotRun {
		t.Fatalf("%s", check)
	}
	for _, e := range g.s.auditStore.List(0) {
		if e.Source == audit.AssuranceSource {
			t.Fatal("stored as the control plane's own")
		}
	}
}
