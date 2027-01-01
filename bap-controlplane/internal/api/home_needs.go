package api

// What Home answers first: what needs a person, what is stopped, and what is not covered.

import (
	"net/http"
	"time"

	"bap-controlplane/internal/setup"
	"bap-controlplane/pkg/types"
)

const homeShown = 5

type homeItem struct {
	Title string `json:"title"`
	When  string `json:"when"`
	Link  string `json:"link"`
}

type homeList struct {
	Count int        `json:"count"`
	Items []homeItem `json:"items"`
	// Problem says what could not be read, so a short list is never taken for the whole one.
	Problem string `json:"problem,omitempty"`
}

type homeGap struct {
	Title string `json:"title"`
	Why   string `json:"why"`
	Link  string `json:"link"`
}

func (l *homeList) add(title string, when time.Time, link string) {
	l.Count++
	if len(l.Items) >= homeShown {
		return
	}
	item := homeItem{Title: title, Link: link}
	if !when.IsZero() {
		item.When = when.UTC().Format(time.RFC3339)
	}
	l.Items = append(l.Items, item)
}

func (s *Server) homeNeedsMe(r *http.Request) homeList {
	out := homeList{Items: []homeItem{}}
	waiting, err := s.inboxFor(r)
	if err != nil {
		out.Problem = "Some waiting requests could not be read."
	}
	for _, item := range waiting {
		title := item.Title
		if item.Who != "" {
			title += " (" + item.Who + ")"
		}
		out.add(title, item.CreatedAt, "#inbox/"+item.Kind+"/"+item.ID)
	}
	return out
}

func (s *Server) homeStopped() homeList {
	out := homeList{Items: []homeItem{}}
	if s.policyStore.GetBundle().KillSwitch {
		out.add("All agents are frozen", time.Time{}, "#freeze")
	}
	if s.registry != nil {
		for _, a := range s.registry.List() {
			name := a.InstanceID
			if name == "" {
				name = a.AgentID
			}
			switch a.Status {
			case types.StatusQuarantined:
				out.add("Frozen: "+name, time.Time{}, "#agents/machines")
			case types.StatusRevoked:
				out.add("Revoked: "+name, time.Time{}, "#agents/machines")
			}
		}
	}
	if s.sessionStore != nil {
		for _, id := range s.sessionStore.ListRevoked() {
			out.add("Session stopped: "+id, time.Time{}, "#activity/sessions")
		}
		for _, user := range s.sessionStore.ListRevokedUsers() {
			out.add("Person stopped: "+user, time.Time{}, "#activity/sessions")
		}
	}
	for _, a := range s.policyStore.AgentApprovals() {
		if a.Status == "blocked" {
			out.add("Program blocked: "+a.Name, a.RequestedAt, "#agents/programs")
		}
	}
	return out
}

func (s *Server) homeNotCovered(f homeFacts) []homeGap {
	out := []homeGap{}
	if !f.enforced {
		out = append(out, homeGap{"Grant rules are off", "A grant needs no rule.", "#policies/cedar"})
	}
	if source, _ := s.setupSource(setup.CallRules); source == "none" {
		out = append(out, homeGap{"No call limits", "An allowed call may use any amount.", "#setup/limits"})
	}
	if !s.taskRequired() {
		out = append(out, homeGap{"Calls need no task", "An agent may act without saying why.", "#setup/tasks"})
	}
	if missing := siemMissing[f.siem]; missing != "" {
		out = append(out, homeGap{"Log delivery", missing, "#settings/health"})
	}
	return append(out, homeGap{"Machines without BAP", "Agents there are not seen or checked.", "#agents/machines"})
}
