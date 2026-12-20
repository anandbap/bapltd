package policy

import (
	"errors"
	"fmt"
	"log"
	"strings"
)

// GrantRule allows one type of agent one operation on one resource.
type GrantRule struct {
	AgentType string `json:"agent_type"` // the instance's definition, or "*" for any
	Action    string `json:"action"`     // or "*"
	Resource  string `json:"resource"`   // exact, "*", or a prefix ending in "*"
}

// GrantRules decide which grants agent instances may be given. They only narrow what the host
// registration already permits. With Enforce off they do nothing. With Enforce on, anything no rule
// allows is refused, so an agent cannot escape a rule by registering under another type.
type GrantRules struct {
	Enforce bool        `json:"enforce"`
	Rules   []GrantRule `json:"rules"`
	// Cedar holds the admin's own policies, evaluated together with Rules (see grant_cedar.go). In an
	// update, leaving it out keeps the current text, so a client that only edits Rules cannot remove
	// a forbid. Send "" to clear it.
	Cedar *string `json:"cedar,omitempty"`
	// ApproveAgents refuses an identity to any program an admin has not approved. Like Cedar, leaving
	// it out of an update keeps it, so editing rules cannot switch the gate off.
	ApproveAgents *bool `json:"approve_agents,omitempty"`
	// HostTrust limits enrolled workstations to the networks IT secures. Kept when left out of an
	// update, like the two above. It is stored here so it shares their endpoint, audit and storage.
	HostTrust *HostTrust `json:"host_trust,omitempty"`
}

// ApprovalRequired reports whether programs need an admin's approval to get an identity.
func (g GrantRules) ApprovalRequired() bool { return g.ApproveAgents != nil && *g.ApproveAgents }

// ErrGrantRule marks a rejected rule set.
var ErrGrantRule = errors.New("invalid grant rule")

const (
	maxGrantRules    = 100
	maxGrantRuleText = 200
)

// Allows reports whether an agent of this type may be given a grant for the operation. It compiles
// the rules; the server uses Store.GrantDecider, which is compiled once per change.
func (g GrantRules) Allows(agentType, action, resource string) bool {
	d, _ := g.Compile()
	return d.Refusal(GrantSubject{AgentType: agentType}, action, resource) == ""
}

// Narrowed returns the agent types that lose something when next replaces g. "*" means every type.
func (g GrantRules) Narrowed(next GrantRules) []string {
	if !next.Enforce {
		return nil
	}
	if !g.Enforce {
		return []string{"*"}
	}
	// What a change to Cedar text takes away cannot be read off the text, so every grant is
	// issued again under the new policies.
	if strings.TrimSpace(g.cedarText()) != strings.TrimSpace(next.cedarText()) {
		return []string{"*"}
	}
	kept := map[GrantRule]bool{}
	for _, r := range next.Rules {
		kept[r] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range g.Rules {
		if !kept[r] && !seen[r.AgentType] {
			seen[r.AgentType] = true
			out = append(out, r.AgentType)
		}
	}
	return out
}

func normalizeGrantRules(in GrantRules) (GrantRules, error) {
	out := GrantRules{Enforce: in.Enforce, Rules: []GrantRule{}, ApproveAgents: in.ApproveAgents}
	var err error
	if out.HostTrust, err = normalizeHostTrust(in.HostTrust); err != nil {
		return out, err
	}
	if text := strings.TrimSpace(in.cedarText()); text != "" {
		out.Cedar = &text
	}
	if len(in.Rules) > maxGrantRules {
		return out, fmt.Errorf("%w: at most %d rules", ErrGrantRule, maxGrantRules)
	}
	seen := map[GrantRule]bool{}
	for _, r := range in.Rules {
		r = GrantRule{AgentType: strings.ToLower(strings.TrimSpace(r.AgentType)), Action: strings.TrimSpace(r.Action), Resource: strings.TrimSpace(r.Resource)}
		for _, v := range []string{r.AgentType, r.Action, r.Resource} {
			if v == "" || len(v) > maxGrantRuleText || strings.ContainsAny(v, " \t\r\n") {
				return out, fmt.Errorf("%w: agent type, action and resource are required and may not contain spaces", ErrGrantRule)
			}
		}
		if !seen[r] {
			seen[r] = true
			out.Rules = append(out.Rules, r)
		}
	}
	return out, nil
}

// GrantRules returns the current rules.
func (s *Store) GrantRules() GrantRules {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.grantRulesLocked()
}

func (s *Store) grantRulesLocked() GrantRules {
	out := GrantRules{Rules: []GrantRule{}}
	if s.grantRules != nil {
		out.Enforce = s.grantRules.Enforce
		out.ApproveAgents = s.grantRules.ApproveAgents
		out.HostTrust = s.grantRules.HostTrust
		out.Rules = append(out.Rules, s.grantRules.Rules...)
		if s.grantRules.Cedar != nil {
			text := *s.grantRules.Cedar
			out.Cedar = &text
		}
	}
	return out
}

// GrantDecider returns the current rules, compiled.
func (s *Store) GrantDecider() *GrantDecider {
	s.mu.RLock()
	source, cached := s.grantRules, s.grantDecider
	s.mu.RUnlock()
	if cached != nil && cached.source == source {
		return cached.decider
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.grantDecider; c != nil && c.source == s.grantRules {
		return c.decider
	}
	d, err := s.grantRulesLocked().Compile()
	if err != nil {
		log.Printf("[policy] grant rules do not compile; refusing grants while they are enforced: %v", err)
	}
	s.grantDecider = &compiledGrantRules{source: s.grantRules, decider: d}
	return d
}

// compiledGrantRules pairs a decider with the rules value it was compiled from. Rules are replaced,
// never edited in place, so pointer identity says whether it is current.
type compiledGrantRules struct {
	source  *GrantRules
	decider *GrantDecider
}

// SetGrantRules replaces the rules and returns the ones they replaced.
func (s *Store) SetGrantRules(next GrantRules) (before GrantRules, err error) {
	clearCedar := next.Cedar != nil && strings.TrimSpace(*next.Cedar) == ""
	next, err = normalizeGrantRules(next)
	if err != nil {
		return GrantRules{}, err
	}
	keep := next.Cedar == nil && !clearCedar
	s.mu.Lock()
	defer s.mu.Unlock()
	before = s.grantRulesLocked()
	if keep {
		next.Cedar = before.Cedar
	}
	if next.ApproveAgents == nil {
		next.ApproveAgents = before.ApproveAgents
	}
	if next.HostTrust == nil {
		next.HostTrust = before.HostTrust
	}
	// Refused here, while the admin can see why, and not later at the first grant request.
	if _, err := next.Compile(); err != nil {
		return before, err
	}
	previous := s.grantRules
	s.grantRules = &next
	if err := s.saveSettingsLocked(); err != nil {
		s.grantRules = previous
		return before, err
	}
	return before, nil
}
