package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/siem"
)

type fakeSIEM struct {
	status  siem.Status
	err     error
	covered bool
}

func (f fakeSIEM) Status(context.Context) (siem.Status, error)    { return f.status, f.err }
func (f fakeSIEM) Covers(context.Context, []string) (bool, error) { return f.covered, f.err }

// One delivery for each health state.
func siemStates() map[string]fakeSIEM {
	now := time.Now()
	return map[string]fakeSIEM{
		healthOK:          {status: siem.Status{Sequence: 1, Confirmation: siem.Indexed, LastSuccess: now}},
		healthUnconfirmed: {status: siem.Status{Sequence: 1, Confirmation: siem.None, LastSuccess: now}},
		healthFailing:     {status: siem.Status{Confirmation: siem.Accepted, LastSuccess: now, FailingSince: now, LastError: "refused"}},
		healthWarning:     {status: siem.Status{Confirmation: siem.Accepted, LastSuccess: now, BehindSince: now.Add(-time.Hour)}},
		healthNotReported: {},
	}
}

func TestHealthSIEM(t *testing.T) {
	s := setupTestServer()
	for state, f := range siemStates() {
		s.SetSIEM(f)
		if c := healthOf(t, s, "siem"); c.State != state {
			t.Errorf("%s: %+v", state, c)
		}
	}
	s.SetSIEM(fakeSIEM{err: errors.New("unreadable")})
	if c := healthOf(t, s, "siem"); c.State != healthNotReported {
		t.Errorf("unreadable: %+v", c)
	}
	s.SetSIEM(siemStates()[healthFailing])
	if c := healthOf(t, s, "siem"); !strings.Contains(c.Detail, "refused") || !strings.Contains(c.Detail, "events waiting") {
		t.Errorf("%+v", c)
	}
	s.SetSIEM(fakeSIEM{status: siem.Status{Confirmation: siem.Accepted, LastSuccess: time.Now()}})
	if c := healthOf(t, s, "siem"); c.State != healthOK || !strings.Contains(c.Detail, "not confirmed") {
		t.Errorf("accepted: %+v", c)
	}
}

func TestHealthSIEMThatStoppedSilently(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, audit.Event{Source: "claude-code", SessionID: "s", FullCommand: "git status", Decision: "ALLOW"})
	s.SetSIEM(fakeSIEM{status: siem.Status{Confirmation: siem.Indexed, LastSuccess: time.Now().Add(-time.Hour)}})
	if c := healthOf(t, s, "siem"); c.State != healthWarning {
		t.Fatalf("%+v", c)
	}
}

func TestHealthOutsideCopy(t *testing.T) {
	s := setupTestServer()
	for state, want := range map[string]string{healthOK: healthUnconfirmed, healthUnconfirmed: healthNotConnected, healthNotReported: healthNotConnected} {
		s.SetSIEM(siemStates()[state])
		if c := healthOf(t, s, "outside_copy"); c.State != want {
			t.Errorf("%s: %+v", state, c)
		}
	}
}

func TestCallDetailSIEM(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, audit.Event{EventID: "c-1", Source: "claude-code", SessionID: "s", FullCommand: "git status", Decision: "ALLOW"})
	says := func(want string) {
		t.Helper()
		var d CallDetail
		if readAs(t, s, "/api/v1/calls/e-c-1", &d); d.Evidence.SIEM != want {
			t.Errorf("%q, want %q", d.Evidence.SIEM, want)
		}
	}
	says("not connected")
	s.SetSIEM(fakeSIEM{err: errors.New("unreadable")})
	says("unknown")
	s.SetSIEM(fakeSIEM{status: siem.Status{Confirmation: siem.Indexed}})
	says("waiting")
	s.SetSIEM(fakeSIEM{status: siem.Status{Confirmation: siem.Indexed}, covered: true})
	says("delivered")
	s.SetSIEM(fakeSIEM{status: siem.Status{Confirmation: siem.None}, covered: true})
	says("sent, not confirmed")
}

func TestHomeSIEM(t *testing.T) {
	s := setupTestServer()
	states := siemStates()
	for state, f := range states {
		s.SetSIEM(f)
		missing := readHome(t, s).Steps[5].Missing
		if want := siemMissing[state]; want == "" && len(missing) != 0 || want != "" && !slices.Contains(missing, want) {
			t.Errorf("%s: %v", state, missing)
		}
	}
}
