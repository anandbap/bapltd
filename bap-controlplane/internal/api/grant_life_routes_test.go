package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

type grantAnswer struct {
	Grants    []GrantLife `json:"grants"`
	Truncated bool        `json:"truncated"`
}

func readGrantLives(t *testing.T, s *Server) grantAnswer {
	t.Helper()
	var got grantAnswer
	if code := readAs(t, s, "/api/v1/access/grants", &got); code != http.StatusOK {
		t.Fatalf("grants: %d", code)
	}
	return got
}

func onlyGrant(t *testing.T, s *Server) GrantLife {
	t.Helper()
	got := readGrantLives(t, s).Grants
	if len(got) != 1 {
		t.Fatalf("want one grant, got %+v", got)
	}
	return got[0]
}

func TestAnIssuedGrantIsLive(t *testing.T) {
	g := newGrantRun(t)
	if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	got := onlyGrant(t, g.s)
	if got.State != grantLive || got.InstanceID != g.inst.ID || got.Action != "HTTP:GET" || got.MaxUses != 1 || got.Uses != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestAnUnusedGrantPastExpiryIsSaid(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, issuedGrant("g1", "i1", time.Minute))
	if got := onlyGrant(t, s); got.State != grantExpiredUnused {
		t.Fatalf("%+v", got)
	}
}

func TestAGrantWithNoReadableExpiryIsNotLive(t *testing.T) {
	s := setupTestServer()
	e := issuedGrant("g1", "i1", time.Minute)
	e.GrantExpires = ""
	ingest(t, s, e)
	if got := onlyGrant(t, s); got.State != grantExpiryUnknown {
		t.Fatalf("%+v", got)
	}
}

func TestARevokedGrantNamesWhoRevokedIt(t *testing.T) {
	s := setupTestServer()
	gone := revocation("g1")
	gone.UserEmail = "pat@example.test"
	ingest(t, s, issuedGrant("g1", "i1", time.Minute), gone)
	if got := onlyGrant(t, s); got.State != grantRevoked || got.RevokedBy != "pat@example.test" {
		t.Fatalf("%+v", got)
	}
}

func TestADelegatedGrantCarriesItsLineage(t *testing.T) {
	g := newGrantRun(t)
	code, body := g.exchange(t, "HTTP:GET", "/orders/7")
	if code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	token := strings.Split(strings.SplitAfter(body, `"access_token":"`)[1], `"`)[0]
	if w := delegateAs(t, g.s, g.agent, g.inst, g.instKey, token, types.DelegateGrantRequest{ChildAgentID: g.agent.AgentID}); w.Code != http.StatusOK {
		t.Fatalf("delegate: %d %s", w.Code, w.Body.String())
	}
	got := readGrantLives(t, g.s).Grants
	if len(got) != 2 || !slices.Equal(got[0].Lineage, []string{g.inst.ID, got[0].InstanceID}) {
		t.Fatalf("%+v", got)
	}
}

func TestARefusedRequestIsNotAGrant(t *testing.T) {
	g := newGrantRun(t)
	g.s.policyStore.SetKillSwitch(true)
	if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code == http.StatusOK {
		t.Fatalf("issued: %s", body)
	}
	if got := readGrantLives(t, g.s).Grants; len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestGrantsSayWhenOlderEventsAreLeftOut(t *testing.T) {
	s := setupTestServer()
	ingest(t, s, issuedGrant("g1", "i1", time.Minute), issuedGrant("g2", "i1", time.Minute))
	s.callReadCap = 1
	if !readGrantLives(t, s).Truncated {
		t.Fatal("older events were left out without saying so")
	}
}
