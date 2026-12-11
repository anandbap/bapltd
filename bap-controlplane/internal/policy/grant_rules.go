package policy

import (
	"errors"
	"fmt"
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
}

// ErrGrantRule marks a rejected rule set.
var ErrGrantRule = errors.New("invalid grant rule")

const (
	maxGrantRules    = 100
	maxGrantRuleText = 200
)

// Allows reports whether an agent of this type may be given a grant for the operation.
func (g GrantRules) Allows(agentType, action, resource string) bool {
	if !g.Enforce {
		return true
	}
	// A grant that does not name its operation and target could be used for anything the host
	// may do, which is what the rules exist to prevent.
	if action == "" || resource == "" {
		return false
	}
	for _, r := range g.Rules {
		if (r.AgentType == "*" || r.AgentType == agentType) &&
			(r.Action == "*" || strings.EqualFold(r.Action, action)) && ruleCovers(r.Resource, resource) {
			return true
		}
	}
	return false
}

func ruleCovers(pattern, resource string) bool {
	if pattern == "*" || pattern == resource {
		return true
	}
	prefix, wild := strings.CutSuffix(pattern, "*")
	return wild && strings.HasPrefix(resource, prefix) && !strings.Contains(resource, "..")
}

// Narrowed returns the agent types that lose something when next replaces g. "*" means every type.
func (g GrantRules) Narrowed(next GrantRules) []string {
	if !next.Enforce {
		return nil
	}
	if !g.Enforce {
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
	out := GrantRules{Enforce: in.Enforce, Rules: []GrantRule{}}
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
		out.Rules = append(out.Rules, s.grantRules.Rules...)
	}
	return out
}

// SetGrantRules replaces the rules and returns the ones they replaced.
func (s *Store) SetGrantRules(next GrantRules) (before GrantRules, err error) {
	next, err = normalizeGrantRules(next)
	if err != nil {
		return GrantRules{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before = s.grantRulesLocked()
	previous := s.grantRules
	s.grantRules = &next
	if err := s.saveSettingsLocked(); err != nil {
		s.grantRules = previous
		return before, err
	}
	return before, nil
}
