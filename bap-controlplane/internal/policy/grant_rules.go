package policy

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// GrantRule allows one type of agent one operation on one resource.
type GrantRule struct {
	AgentType string `json:"agent_type"` // the instance's definition, or "*" for any
	Action    string `json:"action"`     // or "*"
	Resource  string `json:"resource"`   // exact, "*", or a prefix ending in "*"
	// Months is how an admin says how long: 1, 3, 6, 9 or 12. Saving turns it into Until.
	Months int `json:"months,omitempty"`
	// Until is when the rule stops allowing anything. A rule with none allows nothing.
	Until time.Time `json:"until,omitzero"`
	// AddedBy names who added the rule. The server sets it; a caller's value is ignored.
	AddedBy string `json:"added_by,omitempty"`
}

// Key identifies what a rule allows, however long for.
func (r GrantRule) Key() GrantRule {
	return GrantRule{AgentType: r.AgentType, Action: r.Action, Resource: r.Resource}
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
	// HostTrust limits enrolled workstations to the networks IT secures. Kept when left out of an
	// update, like Cedar above. It is stored here so it shares their endpoint, audit and storage.
	HostTrust *HostTrust `json:"host_trust,omitempty"`
	// By names who is saving, for the rules that are new in this update.
	By string `json:"-"`
}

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

// Match returns the first rule that permits the operation, by the same matching the decider uses.
func (g GrantRules) Match(agentType, action, resource string, now time.Time) (GrantRule, bool) {
	for _, r := range g.Rules {
		prefix, wild := strings.CutSuffix(r.Resource, "*")
		if now.Before(r.Until) &&
			(r.AgentType == "*" || r.AgentType == strings.ToLower(agentType)) &&
			(r.Action == "*" || strings.EqualFold(r.Action, action)) &&
			(r.Resource == "*" || r.Resource == resource || wild && strings.HasPrefix(resource, prefix) && !strings.Contains(resource, "..")) {
			return r, true
		}
	}
	return GrantRule{}, false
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
		kept[r.Key()] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range g.Rules {
		if !kept[r.Key()] && !seen[r.AgentType] {
			seen[r.AgentType] = true
			out = append(out, r.AgentType)
		}
	}
	return out
}

func normalizeGrantRules(in GrantRules) (GrantRules, error) {
	out := GrantRules{Enforce: in.Enforce, Rules: []GrantRule{}}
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
	seen := map[GrantRule]int{} // where each rule's key sits in out.Rules
	for _, r := range in.Rules {
		// Until is never taken from the caller: it comes from Months, or from the rule already stored.
		r = GrantRule{AgentType: strings.ToLower(strings.TrimSpace(r.AgentType)), Action: strings.TrimSpace(r.Action), Resource: strings.TrimSpace(r.Resource), Months: r.Months}
		if r.Months != 0 && !ValidMonths(r.Months) {
			return out, fmt.Errorf("%w: a rule lasts 1, 3, 6, 9 or 12 months", ErrGrantRule)
		}
		for _, v := range []string{r.AgentType, r.Action, r.Resource} {
			if v == "" || len(v) > maxGrantRuleText || strings.ContainsAny(v, " \t\r\n") {
				return out, fmt.Errorf("%w: agent type, action and resource are required and may not contain spaces", ErrGrantRule)
			}
		}
		// The same rule twice is one rule, and the copy that says how long renews it.
		if i, ok := seen[r.Key()]; !ok {
			seen[r.Key()] = len(out.Rules)
			out.Rules = append(out.Rules, r)
		} else if r.Months != 0 {
			out.Rules[i] = r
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
	by := next.By
	next, err = normalizeGrantRules(next)
	if err != nil {
		return GrantRules{}, err
	}
	keep := next.Cedar == nil && !clearCedar
	s.mu.Lock()
	defer s.mu.Unlock()
	before = s.grantRulesLocked()
	// Every save carries the whole list, so only Months may move an expiry.
	stored, addedBy := map[GrantRule]time.Time{}, map[GrantRule]string{}
	for _, r := range before.Rules {
		stored[r.Key()], addedBy[r.Key()] = r.Until, r.AddedBy
	}
	for i, r := range next.Rules {
		until, known := stored[r.Key()]
		switch {
		case r.Months != 0:
			until = time.Now().UTC().AddDate(0, r.Months, 0)
		case !known:
			return before, fmt.Errorf("%w: say how long the rule for %q lasts: months 1, 3, 6, 9 or 12", ErrGrantRule, r.AgentType)
		}
		next.Rules[i].Months, next.Rules[i].Until = 0, until
		if known {
			next.Rules[i].AddedBy = addedBy[r.Key()]
		} else {
			next.Rules[i].AddedBy = by
		}
	}
	if keep {
		next.Cedar = before.Cedar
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
