package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"bap-controlplane/internal/policy"
)

// Two servers on one data folder stand for two nodes: the same database and the same secret.
func twoNodes(t *testing.T) (*Server, *Server) {
	t.Helper()
	dir := t.TempDir()
	return durableFixture(t, dir), durableFixture(t, dir)
}

func TestAStreamTicketWorksOnce(t *testing.T) {
	a, b := twoNodes(t)
	ticket, err := a.issueStreamTicket()
	if err != nil {
		t.Fatal(err)
	}
	if !b.consumeStreamTicket(ticket) {
		t.Fatal("the other node refused a new ticket")
	}
	if a.consumeStreamTicket(ticket) || b.consumeStreamTicket(ticket) {
		t.Fatal("a used ticket was accepted again")
	}
	if a.consumeStreamTicket(ticket + "x") {
		t.Fatal("an altered ticket was accepted")
	}
}

func TestSignInStateAndCookieHoldOnAnotherNode(t *testing.T) {
	a, b := twoNodes(t)
	key := a.minter.DeriveKey("bap/approver-signin/v1")
	state := newSignedState(key)
	if !signedStateValid(b.minter.DeriveKey("bap/approver-signin/v1"), state, 600e9) || a.approverSignIn(state) != b.approverSignIn(state) {
		t.Fatal("the other node cannot finish this sign-in")
	}
	if signedStateValid(key, state+"x", 600e9) {
		t.Fatal("an altered state was accepted")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: approverCookieName, Value: a.signApproverCookie(approverSession{Email: "a@example.test"})})
	if _, err := b.parseApproverCookie(r); err != nil {
		t.Fatalf("the other node refused the approver: %v", err)
	}
}

func TestObservationsFromTwoNodesAddUp(t *testing.T) {
	a, b := twoNodes(t)
	rule := policy.GrantRule{AgentType: "reviewer", Action: "repo:read", Resource: "/repo/*"}
	for range 3 {
		a.agentActivity.observe(rule)
	}
	for range 2 {
		b.agentActivity.observe(rule)
	}
	_, suggested := a.agentActivity.snapshot(nil)
	if len(suggested) != 1 || suggested[0].Seen != 5 {
		t.Fatalf("got %+v, want one rule seen 5 times", suggested)
	}
}
