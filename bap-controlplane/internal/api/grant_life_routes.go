package api

import (
	"net/http"
	"slices"
	"time"
)

// GrantLife is one issued grant from issue to its end, as the log tells it.
type GrantLife struct {
	ID         string   `json:"grant_id"`
	Agent      string   `json:"agent,omitempty"`
	InstanceID string   `json:"instance_id,omitempty"`
	Lineage    []string `json:"lineage,omitempty"` // instances, first delegator first
	Person     string   `json:"person,omitempty"`
	Action     string   `json:"action"`
	Resource   string   `json:"resource,omitempty"`
	Issued     string   `json:"issued"`
	Expires    string   `json:"expires,omitempty"`
	MaxUses    int      `json:"max_uses"`
	Uses       int      `json:"uses"`
	State      string   `json:"state"`
	RevokedBy  string   `json:"revoked_by,omitempty"`
}

const (
	grantRevoked       = "revoked"
	grantUsed          = "used"
	grantLive          = "live"
	grantExpiredUnused = "expired_unused"
	grantExpiryUnknown = "expiry_unknown"
)

// grantState never calls a grant live without an expiry that says it is.
func grantState(revoked bool, uses int, expires string, now time.Time) string {
	until, err := time.Parse(time.RFC3339, expires)
	switch {
	case revoked:
		return grantRevoked
	case uses > 0:
		return grantUsed
	case err != nil:
		return grantExpiryUnknown
	case !now.Before(until):
		return grantExpiredUnused
	}
	return grantLive
}

func (s *Server) handleGrantLives(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	calls, events, truncated := s.recentCalls()
	uses := map[string]int{}
	for _, c := range calls {
		if c.GrantID != "" && c.Kind == "api" {
			uses[c.GrantID] = c.Uses
		}
	}
	revokedBy := map[string]string{}
	for _, e := range events {
		if e.IsGrantRevocation() {
			revokedBy[e.GrantID] = e.UserEmail
		}
	}
	now := time.Now()
	grants := []GrantLife{}
	for _, e := range slices.Backward(events) { // newest first
		if !e.IsGrantRecord() || e.Decision != "ALLOW" || e.GrantID == "" {
			continue
		}
		who, revoked := revokedBy[e.GrantID]
		g := GrantLife{ID: e.GrantID, InstanceID: e.InstanceID, Lineage: e.Lineage, Person: e.UserEmail,
			Action: e.CanonicalAction, Resource: e.CanonicalResource, Issued: e.Timestamp, Expires: e.GrantExpires,
			MaxUses: e.GrantMaxUses, Uses: uses[e.GrantID], RevokedBy: who,
			State: grantState(revoked, uses[e.GrantID], e.GrantExpires, now)}
		if in, ok := s.instances.Get(e.InstanceID); ok {
			g.Agent = in.Definition
		}
		grants = append(grants, g)
	}
	s.writeTelemetry(w, r, map[string]any{"grants": grants, "truncated": truncated})
}
