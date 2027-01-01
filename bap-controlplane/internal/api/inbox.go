package api

// Everything that waits for a person, from every place that holds such things.

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/hitl"
	"bap-controlplane/internal/writeapproval"
)

// inboxItem is one thing waiting. Every text in it may come from an agent: a screen shows it as text.
type inboxItem struct {
	Kind      string    `json:"kind"` // call, access, escalation, agent_program or workstation
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Who       string    `json:"who"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	DecideAt  string    `json:"decide_at"`
	CanDecide bool      `json:"can_decide"`
}

type inboxSource func(admin bool) ([]inboxItem, error)

func (s *Server) inboxSources() []inboxSource {
	return []inboxSource{s.waitingCalls, s.waitingAccess, s.waitingEscalations, s.waitingPrograms, s.waitingPasskeys}
}

// waitingPasskeys lists what a person must approve on their own machine. Nobody decides it here.
func (s *Server) waitingPasskeys(bool) ([]inboxItem, error) {
	var out []inboxItem
	for _, p := range s.passkeys.ListPending() {
		q := p.Request
		title := q.Command
		if title == "" {
			title = "An approval on " + q.Workstation
		}
		item := inboxItem{Kind: "workstation", ID: q.RequestID, Title: title, Who: q.User,
			Detail: "Waiting for this person's passkey.", DecideAt: "#inbox/workstation/" + q.RequestID}
		item.CreatedAt, _ = time.Parse(time.RFC3339, q.CreatedAt)
		item.ExpiresAt, _ = time.Parse(time.RFC3339, q.ExpiresAt)
		out = append(out, item)
	}
	return out, nil
}

// handleInbox serves GET /api/v1/inbox.
func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	items, err := s.inboxFor(r)
	warning := ""
	if err != nil {
		log.Printf("[inbox] a source failed: %v", err)
		warning = "Some waiting items could not be read. This list is not complete."
	}
	teams := "Not set"
	if s.teamsSet.Load() {
		teams = "Set"
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "warning": warning, "teams": teams})
}

// inboxFor lists what waits, oldest first. A source that fails does not hide the others: its error
// is returned with what the rest hold.
func (s *Server) inboxFor(r *http.Request) ([]inboxItem, error) {
	return collectInbox(s.inboxSources(), s.isAdminCaller(r))
}

func collectInbox(sources []inboxSource, admin bool) ([]inboxItem, error) {
	items := []inboxItem{}
	var broken []error
	for _, source := range sources {
		found, err := source(admin)
		if err != nil {
			broken = append(broken, err)
		}
		items = append(items, found...)
	}
	slices.SortStableFunc(items, func(a, b inboxItem) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return items, errors.Join(broken...)
}

func (s *Server) waitingCalls(admin bool) ([]inboxItem, error) {
	var out []inboxItem
	for _, q := range s.writeApprovals.List() {
		if q.Status != writeapproval.Pending {
			continue
		}
		op := q.Operation
		who := op.UserEmail
		if who == "" {
			who = op.Subject
		}
		out = append(out, inboxItem{Kind: "call", ID: q.ID, Title: op.Action + " on " + op.Resource, Who: who, Detail: op.Detail,
			CreatedAt: q.RequestedAt, ExpiresAt: q.ExpiresAt, DecideAt: "#inbox/call/" + q.ID, CanDecide: admin})
	}
	return out, nil
}

func (s *Server) waitingAccess(admin bool) ([]inboxItem, error) {
	var out []inboxItem
	for _, q := range s.access.List() {
		if q.Status != access.Pending {
			continue
		}
		who := q.Requester
		if who == "" {
			who = q.InstanceID
		}
		out = append(out, inboxItem{Kind: "access", ID: q.ID, Title: q.Action + " on " + q.Resource, Who: who, Detail: q.Purpose,
			CreatedAt: q.RequestedAt, DecideAt: "#access", CanDecide: admin})
	}
	return out, nil
}

func (s *Server) waitingEscalations(admin bool) ([]inboxItem, error) {
	var out []inboxItem
	for _, q := range s.escalationMgr.ListEscalations() {
		if q.Status != hitl.StatusPending || q.ExpiresAt != nil && time.Now().After(*q.ExpiresAt) {
			continue
		}
		item := inboxItem{Kind: "escalation", ID: q.EscalationID, Title: q.Action + " on " + q.Resource, Who: q.AgentID, Detail: q.Reason,
			CreatedAt: q.RequestedAt, DecideAt: "#access/approvals", CanDecide: admin}
		if q.ExpiresAt != nil {
			item.ExpiresAt = *q.ExpiresAt
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Server) waitingPrograms(admin bool) ([]inboxItem, error) {
	var out []inboxItem
	for _, a := range s.policyStore.AgentApprovals() {
		if a.Status != "pending" {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.Program
		}
		out = append(out, inboxItem{Kind: "agent_program", ID: a.ID, Title: "Approve the program " + name, Who: a.Host, Detail: a.Program,
			CreatedAt: a.RequestedAt, DecideAt: "#agents/programs", CanDecide: admin})
	}
	return out, nil
}
