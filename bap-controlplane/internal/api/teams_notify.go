package api

// A Teams message for each new thing that waits. It carries what kind of thing it is and a link:
// nothing an agent wrote, and no way to approve from Teams. It runs on its own, so a Teams that is
// down or slow never delays or changes a call.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const teamsEvery = 10 * time.Second

var teamsTitles = map[string]string{
	"call":          "A call is waiting for a person",
	"access":        "An agent asks for access",
	"escalation":    "An agent asks for a step up",
	"agent_program": "A new program is waiting for approval",
	"workstation":   "A person's passkey is waited for",
}

// teamsCard is the body a Teams Workflows webhook takes: one Adaptive Card.
func teamsCard(title, link string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body":    []any{map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": true}},
				"actions": []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in BAP", "url": link}},
			},
		}},
	})
}

type teamsPoster struct {
	base  string
	since time.Time
	sent  map[string]bool
	post  func([]byte) error
}

func newTeamsPoster(base string, since time.Time, post func([]byte) error) *teamsPoster {
	return &teamsPoster{base: strings.TrimRight(base, "/"), since: since, sent: map[string]bool{}, post: post}
}

// sweep posts each item made since the start once. One that fails is tried again next time.
func (p *teamsPoster) sweep(items []inboxItem) {
	waiting := map[string]bool{}
	for _, item := range items {
		key := item.Kind + "/" + item.ID
		waiting[key] = true
		// A passkey request's time has whole seconds.
		if p.sent[key] || item.CreatedAt.Before(p.since.Truncate(time.Second)) {
			continue
		}
		card, err := teamsCard(teamsTitles[item.Kind], p.base+"/dashboard/#inbox/"+item.Kind+"/"+url.PathEscape(item.ID))
		if err == nil {
			err = p.post(card)
		}
		if err != nil {
			log.Printf("[teams] a message was not sent; it will be tried again: %v", err)
			return
		}
		p.sent[key] = true
	}
	for key := range p.sent {
		if !waiting[key] {
			delete(p.sent, key)
		}
	}
}

// postTeams sends one card. Its errors never name the address, which is a secret.
func postTeams(client *http.Client, address string) func([]byte) error {
	return func(card []byte) error {
		res, err := client.Post(address, "application/json", bytes.NewReader(card))
		if err != nil {
			return errors.New("Teams could not be reached")
		}
		res.Body.Close()
		if res.StatusCode/100 != 2 {
			return errors.New("Teams refused the message: " + res.Status)
		}
		return nil
	}
}

// StartTeams starts the messages when an address is set.
func (s *Server) StartTeams(ctx context.Context, address, base string) error {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil
	}
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("BAP_TEAMS_WEBHOOK_URL must be an https address")
	}
	client := &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	poster := newTeamsPoster(base, time.Now(), postTeams(client, address))
	s.teamsSet.Store(true)
	go func() {
		tick := time.NewTicker(teamsEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				// A source that fails leaves its items out for this round only.
				items, err := collectInbox(s.inboxSources(), false)
				if err == nil {
					poster.sweep(items)
				}
			}
		}
	}()
	return nil
}
