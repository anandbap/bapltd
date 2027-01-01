package api

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTeamsCardHoldsATitleAndALinkOnly(t *testing.T) {
	raw, err := teamsCard("A call is waiting", "https://bap.example.test/dashboard/#inbox/call/1")
	if err != nil || !json.Valid(raw) {
		t.Fatalf("%s %v", raw, err)
	}
	card := string(raw)
	for _, want := range []string{"application/vnd.microsoft.card.adaptive", "A call is waiting", "/dashboard/#inbox/call/1", "Action.OpenUrl"} {
		if !strings.Contains(card, want) {
			t.Errorf("no %q in %s", want, card)
		}
	}
	for _, never := range []string{"Action.Submit", "Action.Execute", "Action.Http"} {
		if strings.Contains(card, never) {
			t.Errorf("the card can act: %s", never)
		}
	}
}

func TestTeamsPostsEachNewItemOnceAndNoRequestFields(t *testing.T) {
	start := time.Now()
	var posted []string
	fail := true
	p := newTeamsPoster("https://bap.example.test/", start, func(card []byte) error {
		if fail {
			return errors.New("down")
		}
		posted = append(posted, string(card))
		return nil
	})
	items := []inboxItem{
		{Kind: "call", ID: "old", CreatedAt: start.Add(-time.Hour)},
		{Kind: "call", ID: "new", Title: "refund on /orders/7", Who: "dev@example.test", Detail: "amount=50", CreatedAt: start.Add(time.Second)},
	}
	p.sweep(items) // Teams is down: nothing is marked as sent
	fail = false
	p.sweep(items)
	p.sweep(items)
	if len(posted) != 1 || !strings.Contains(posted[0], "#inbox/call/new") {
		t.Fatalf("%v", posted)
	}
	for _, field := range []string{"amount", "orders/7", "dev@example.test"} {
		if strings.Contains(posted[0], field) {
			t.Errorf("the card holds %q", field)
		}
	}
}

func TestTeamsAddressMustBeHTTPS(t *testing.T) {
	s := setupTestServer()
	for _, bad := range []string{"http://example.test/hook", "not a url", "https://"} {
		if err := s.StartTeams(t.Context(), bad, "https://bap.example.test"); err == nil || strings.Contains(err.Error(), "hook") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := s.StartTeams(t.Context(), "", "https://bap.example.test"); err != nil || s.teamsSet.Load() {
		t.Errorf("no address is fine and stays Not set: %v", err)
	}
}
