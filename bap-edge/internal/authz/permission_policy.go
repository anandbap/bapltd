package authz

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"bap-layers"
)

// BAP-925 / BAP-924: data-driven permission policy.
//
// Tool and effect knowledge lives in JSON data (embedded default, optionally replaced by an
// HMAC-signed administrator override), not in Go switch statements. The engine only matches
// (action, resource) pairs against rules and applies a decision tier:
//
//	allow   - auto-minted
//	approve - requires verified out-of-band human approval
//	deny    - never grantable, not even with human approval
//
// Hard invariants (IsHighRiskEscalationAction, non-reliance) remain in code and always apply
// on top of this policy; the policy can only be stricter than them, never looser.

var (
	ErrActionDenied            = errors.New("permission policy denies this action: it is never grantable to an agent")
	ErrWildcardNotPermitted    = errors.New("wildcard permission is not permitted")
	ErrMintCapExceeded         = errors.New("per-session permit mint cap exceeded")
	ErrSigningSecretMissing    = errors.New("permit signing secret is not configured; refusing to operate (fail-closed)")
	ErrPermissionPolicyInvalid = errors.New("permission policy is invalid")
)

// PermissionTier is the decision attached to an (action, resource) pair.
type PermissionTier string

const (
	TierAllow   PermissionTier = "allow"
	TierApprove PermissionTier = "approve"
	TierDeny    PermissionTier = "deny"
)

func tierRank(t PermissionTier) int {
	switch t {
	case TierDeny:
		return 2
	case TierApprove:
		return 1
	}
	return 0
}

// PermissionRule maps action patterns (path.Match globs where ':' is an ordinary character)
// to the control they fall under; the policy layers set each control's level. A rule with no
// ResourceMatch applies to in-boundary resources only, unless Scope is "any". A rule with
// ResourceMatch applies only to resources matching a pattern.
type PermissionRule struct {
	ID            string   `json:"id"`
	Control       string   `json:"control"`
	Match         []string `json:"match"`
	ResourceMatch []string `json:"resource_match,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	// NoAutoApprove marks a rule that step-up auto-approve (BAP-1100) can never satisfy.
	NoAutoApprove bool `json:"no_auto_approve,omitempty"`
}

// Ceiling bounds every grant minted in a session; mints can only be clamped down to it.
// MaxUsesPerGrant / MaxTTLSeconds are the DEFAULT class (single-use by default). Classes carve out
// bounded exceptions for specific actions, for example multiple uses for in-workspace edits (BAP-1102).
type Ceiling struct {
	MaxUsesPerGrant    int            `json:"max_uses_per_grant"`
	MaxTTLSeconds      int            `json:"max_ttl_seconds"`
	MaxMintsPerSession int            `json:"max_mints_per_session"`
	Classes            []CeilingClass `json:"classes,omitempty"`
}

// CeilingClass is a named ceiling that applies to grants whose actions all match Match (and, when
// ResourceMatch is set, whose resources all match it). A grant that mixes classes gets the strictest
// limits of the classes involved, so a class can never be used to widen another action.
type CeilingClass struct {
	ID              string   `json:"id"`
	Match           []string `json:"match"`
	ResourceMatch   []string `json:"resource_match,omitempty"`
	MaxUsesPerGrant int      `json:"max_uses_per_grant"`
	MaxTTLSeconds   int      `json:"max_ttl_seconds"`
}

// DefaultGrantClass labels grants that fall under the default ceiling.
const DefaultGrantClass = "single_use"

// PermissionPolicy is the full data-driven policy document.
type PermissionPolicy struct {
	Version           int                 `json:"version"`
	BoundaryPrefixes  []string            `json:"boundary_prefixes"`
	ResourceWildcards []string            `json:"resource_wildcards"`
	WildcardNarrowing map[string][]string `json:"wildcard_narrowing"`
	Ceiling           Ceiling             `json:"ceiling"`
	Rules             []PermissionRule    `json:"rules"`
}

// PairDecision is the policy outcome for one (action, resource) pair.
type PairDecision struct {
	Action   string
	Resource string
	Tier     PermissionTier
	RuleID   string
	Reason   string
	// NoAutoApprove is true when any matching rule forbids step-up auto-approve.
	NoAutoApprove bool
	// Passkey is true when the person who approves must use a passkey.
	Passkey bool
	// Layer is what the policy layers decided and which of them set it.
	Layer layers.Decision
}

// PolicyEvaluation aggregates per-pair decisions.
type PolicyEvaluation struct {
	Decisions     []PairDecision
	Denied        []PairDecision
	NeedsApproval []PairDecision
}

//go:embed default_permission_policy.json
var defaultPermissionPolicyJSON []byte

var (
	defaultPolicyOnce sync.Once
	defaultPolicy     *PermissionPolicy
	defaultPolicyErr  error
)

// DefaultPermissionPolicy returns the embedded baseline policy.
func DefaultPermissionPolicy() (*PermissionPolicy, error) {
	return baseDefaultPermissionPolicy()
}

func baseDefaultPermissionPolicy() (*PermissionPolicy, error) {
	defaultPolicyOnce.Do(func() {
		defaultPolicy, defaultPolicyErr = ParsePermissionPolicy(defaultPermissionPolicyJSON)
	})
	return defaultPolicy, defaultPolicyErr
}

// ParsePermissionPolicy parses and validates a policy document. Validation is strict and
// fail-closed: an allow default tier, unknown tiers or malformed patterns are rejected.
func ParsePermissionPolicy(data []byte) (*PermissionPolicy, error) {
	var p PermissionPolicy
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPermissionPolicyInvalid, err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrPermissionPolicyInvalid, p.Version)
	}
	if len(p.BoundaryPrefixes) == 0 {
		return nil, fmt.Errorf("%w: boundary_prefixes must not be empty", ErrPermissionPolicyInvalid)
	}
	if p.Ceiling.MaxUsesPerGrant <= 0 || p.Ceiling.MaxTTLSeconds <= 0 || p.Ceiling.MaxMintsPerSession <= 0 {
		return nil, fmt.Errorf("%w: ceiling values must be positive", ErrPermissionPolicyInvalid)
	}
	for i := range p.Ceiling.Classes {
		c := &p.Ceiling.Classes[i]
		if c.ID == "" || len(c.Match) == 0 || c.MaxUsesPerGrant <= 0 || c.MaxTTLSeconds <= 0 {
			return nil, fmt.Errorf("%w: ceiling class %d needs an id, match patterns and positive limits", ErrPermissionPolicyInvalid, i)
		}
		for _, pat := range append(append([]string{}, c.Match...), c.ResourceMatch...) {
			if _, err := path.Match(strings.ToLower(pat), ""); err != nil {
				return nil, fmt.Errorf("%w: ceiling class %s has bad pattern %q: %v", ErrPermissionPolicyInvalid, c.ID, pat, err)
			}
		}
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ID == "" {
			return nil, fmt.Errorf("%w: rule %d has no id", ErrPermissionPolicyInvalid, i)
		}
		if r.Control == "" {
			return nil, fmt.Errorf("%w: rule %s names no control", ErrPermissionPolicyInvalid, r.ID)
		}
		if r.Scope != "" && r.Scope != "any" && r.Scope != "workspace" {
			return nil, fmt.Errorf("%w: rule %s has invalid scope %q", ErrPermissionPolicyInvalid, r.ID, r.Scope)
		}
		if len(r.Match) == 0 {
			return nil, fmt.Errorf("%w: rule %s has no match patterns", ErrPermissionPolicyInvalid, r.ID)
		}
		for _, pat := range append(append([]string{}, r.Match...), r.ResourceMatch...) {
			if _, err := path.Match(strings.ToLower(pat), ""); err != nil {
				return nil, fmt.Errorf("%w: rule %s has bad pattern %q: %v", ErrPermissionPolicyInvalid, r.ID, pat, err)
			}
		}
	}
	for k, v := range p.WildcardNarrowing {
		if !strings.Contains(k, "*") {
			return nil, fmt.Errorf("%w: wildcard_narrowing key %q is not a wildcard", ErrPermissionPolicyInvalid, k)
		}
		for _, a := range v {
			if strings.Contains(a, "*") {
				return nil, fmt.Errorf("%w: wildcard_narrowing for %q must not contain wildcards", ErrPermissionPolicyInvalid, k)
			}
		}
	}
	return &p, nil
}

// InBoundary reports whether a resource lies inside the workspace boundary.
func (p *PermissionPolicy) InBoundary(res string) bool {
	r := strings.ToLower(strings.TrimSpace(res))
	if strings.Contains(r, "..") {
		return false // path traversal can never be proven in-boundary by prefix alone
	}
	if strings.HasPrefix(r, repoFileScheme) {
		return true // names one workspace file; outside-workspace writes are refused before this
	}
	for _, b := range p.BoundaryPrefixes {
		b = strings.ToLower(strings.TrimSpace(b))
		if r == b || strings.HasPrefix(r, b+"/") {
			return true
		}
	}
	return false
}

// NarrowWildcards expands the policy-defined wildcard narrowings and rejects every other
// wildcard. It returns the resulting actions and whether any narrowing happened.
func (p *PermissionPolicy) NarrowWildcards(actions []string) ([]string, bool, error) {
	var out []string
	narrowed := false
	for _, act := range actions {
		trim := strings.TrimSpace(act)
		if !strings.Contains(trim, "*") {
			out = append(out, trim)
			continue
		}
		repl, ok := p.WildcardNarrowing[strings.ToLower(trim)]
		if !ok || len(repl) == 0 {
			return nil, false, fmt.Errorf("%w: %q", ErrWildcardNotPermitted, trim)
		}
		out = append(out, repl...)
		narrowed = true
	}
	return out, narrowed, nil
}

// NarrowResources maps root-style wildcard resources to the current workspace.
func (p *PermissionPolicy) NarrowResources(resources []string) ([]string, bool) {
	var out []string
	narrowed := false
	for _, res := range resources {
		lower := strings.ToLower(strings.TrimSpace(res))
		hit := false
		for _, w := range p.ResourceWildcards {
			if lower == strings.ToLower(w) {
				hit = true
				break
			}
		}
		if hit {
			out = append(out, "workspace://current")
			narrowed = true
		} else {
			out = append(out, strings.TrimSpace(res))
		}
	}
	return out, narrowed
}

func globAny(patterns []string, s string) bool {
	for _, pat := range patterns {
		if ok, _ := path.Match(strings.ToLower(pat), s); ok {
			return true
		}
	}
	return false
}

func (r *PermissionRule) appliesToResource(p *PermissionPolicy, res string) bool {
	lower := strings.ToLower(strings.TrimSpace(res))
	if len(r.ResourceMatch) > 0 {
		return globAny(r.ResourceMatch, lower)
	}
	if r.Scope == "any" {
		return true
	}
	return p.InBoundary(res)
}

// decide resolves one (action, resource) pair: the pair falls under every matching rule's control, or
// "unmatched", and the strictest level the layers give any of them applies.
func (p *PermissionPolicy) decide(st layers.Stack, action, resource string) PairDecision {
	a := strings.ToLower(strings.TrimSpace(action))
	var matched []*PermissionRule
	var controls []string
	noAuto := false
	for i := range p.Rules {
		r := &p.Rules[i]
		if !globAny(r.Match, a) || !r.appliesToResource(p, resource) {
			continue
		}
		matched, controls = append(matched, r), append(controls, r.Control)
		noAuto = noAuto || r.NoAutoApprove
	}
	d := layers.Evaluate(st, controls, time.Now())
	best := PairDecision{Action: action, Resource: resource, Tier: TierDeny, RuleID: "default", Reason: "no rule matches", Layer: d,
		NoAutoApprove: noAuto}
	switch d.Level {
	case layers.Allow:
		best.Tier = TierAllow
	case layers.Typed:
		best.Tier = TierApprove
	case layers.Passkey:
		best.Tier, best.Passkey = TierApprove, true
	}
	for _, r := range matched {
		if r.Control == d.Control {
			best.RuleID, best.Reason = r.ID, r.Reason
			break
		}
	}
	if best.Tier == TierDeny || d.Source != layers.SourceRealm {
		best.Reason += "; " + heldBy(d)
	}
	// Sensitive files are a floor in code: no policy file or administrator toggle lowers it.
	switch {
	case a == SensitiveUnknownAction:
		best.Tier, best.RuleID, best.Reason = TierDeny, "sensitive-paths", "the list of sensitive paths cannot be verified"
	case a == SensitiveWriteAction:
		best.NoAutoApprove = true
		if tierRank(best.Tier) < tierRank(TierApprove) {
			best.Tier, best.RuleID, best.Reason = TierApprove, "sensitive-paths", "changing this file needs a person"
		}
	}
	return best
}

// Evaluate decides every (action, resource) pair of a permission ask.
func (p *PermissionPolicy) Evaluate(actions, resources []string) PolicyEvaluation {
	if len(resources) == 0 {
		resources = []string{"workspace://current"}
	}
	var ev PolicyEvaluation
	st := currentLayers() // one reading of the layers for the whole ask
	for _, act := range actions {
		for _, res := range resources {
			d := p.decide(st, act, res)
			ev.Decisions = append(ev.Decisions, d)
			switch d.Tier {
			case TierDeny:
				ev.Denied = append(ev.Denied, d)
			case TierApprove:
				ev.NeedsApproval = append(ev.NeedsApproval, d)
			}
		}
	}
	return ev
}

// ClampCeiling bounds requested uses and TTL by the policy ceiling.
func (p *PermissionPolicy) ClampCeiling(maxUses int, ttl time.Duration) (int, time.Duration, bool) {
	clamped := false
	if maxUses > p.Ceiling.MaxUsesPerGrant {
		maxUses = p.Ceiling.MaxUsesPerGrant
		clamped = true
	}
	maxTTL := time.Duration(p.Ceiling.MaxTTLSeconds) * time.Second
	if ttl > maxTTL {
		ttl = maxTTL
		clamped = true
	}
	return maxUses, ttl, clamped
}

// classFor returns the ceiling class an action falls in for the given resources, or nil for the
// default class. The first matching class wins.
func (p *PermissionPolicy) classFor(action string, resources []string) *CeilingClass {
	a := strings.ToLower(strings.TrimSpace(action))
	for i := range p.Ceiling.Classes {
		c := &p.Ceiling.Classes[i]
		if !globAny(c.Match, a) {
			continue
		}
		if len(c.ResourceMatch) > 0 {
			all := true
			for _, res := range resources {
				if !globAny(c.ResourceMatch, strings.ToLower(strings.TrimSpace(res))) {
					all = false
					break
				}
			}
			if !all {
				continue
			}
		}
		return c
	}
	return nil
}

// ClampCeilingFor bounds requested uses and TTL by the ceiling that applies to the requested actions
// and resources. Every action contributes its class limits and the strictest limit wins, so mixing an
// edit with a push yields the default (single-use) limits. It also returns the grant class label.
func (p *PermissionPolicy) ClampCeilingFor(actions, resources []string, maxUses int, ttl time.Duration) (int, time.Duration, bool, string) {
	limitUses := p.Ceiling.MaxUsesPerGrant
	limitTTL := p.Ceiling.MaxTTLSeconds
	class := DefaultGrantClass
	if len(actions) > 0 {
		limitUses, limitTTL = int(^uint(0)>>1), int(^uint(0)>>1)
		for _, act := range actions {
			uses, secs, id := p.Ceiling.MaxUsesPerGrant, p.Ceiling.MaxTTLSeconds, DefaultGrantClass
			if c := p.classFor(act, resources); c != nil {
				uses, secs, id = c.MaxUsesPerGrant, c.MaxTTLSeconds, c.ID
			}
			if uses < limitUses || (uses == limitUses && secs < limitTTL) {
				class = id
			}
			if uses < limitUses {
				limitUses = uses
			}
			if secs < limitTTL {
				limitTTL = secs
			}
		}
	}
	clamped := false
	if maxUses > limitUses {
		maxUses = limitUses
		clamped = true
	}
	if maxTTL := time.Duration(limitTTL) * time.Second; ttl > maxTTL {
		ttl = maxTTL
		clamped = true
	}
	// A default-class grant that still carries several uses (a legacy override without classes) is
	// labelled honestly rather than "single_use".
	if class == DefaultGrantClass && maxUses > 1 {
		class = "multi_use"
	}
	return maxUses, ttl, clamped, class
}

// FormatPairs renders decisions for error messages and audit reasons.
func FormatPairs(ds []PairDecision) string {
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s on %s [rule %s: %s]", d.Action, d.Resource, d.RuleID, d.Reason))
	}
	return strings.Join(parts, "; ")
}

// LoadPermissionPolicy returns the policy a ZSP state directory is held to. Nothing in that directory
// can change it: levels come from the signed Realm and Enclave layers.
func LoadPermissionPolicy(_, _ string) (*PermissionPolicy, error) {
	return DefaultPermissionPolicy()
}

// countSessionGrants counts grant files already minted for a session (burned and expired included).
func countSessionGrants(zspDir, sessionID string) int {
	entries, err := os.ReadDir(grantsDirForSession(zspDir, sessionID))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}
