// Package authority computes the authority a managed agent instance may receive
// for a typed intent (BAP-1504).
//
// It is pure decision logic. It does not authenticate anyone: the caller must
// pass in a delegation, policy and approval that it has already verified. It
// does not persist decisions or mint grants, and no API handler calls it yet.
package authority

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion is the only request schema this package understands.
const SchemaVersion = "bap.authz/v1"

// Outcome is the issuer's decision.
type Outcome string

const (
	Allow           Outcome = "allow"
	AllowReduced    Outcome = "allow_reduced"
	RequireApproval Outcome = "require_approval"
	Deny            Outcome = "deny"
)

// Reason is a stable, machine-readable explanation of a decision.
type Reason string

const (
	ReasonUnknownSchema      Reason = "unknown_schema_version"
	ReasonMissingIdentity    Reason = "missing_identity"
	ReasonMissingIntent      Reason = "missing_intent"
	ReasonInvalidOperation   Reason = "invalid_operation"
	ReasonAmbiguousResource  Reason = "ambiguous_resource"
	ReasonInvalidRequest     Reason = "invalid_request"
	ReasonInvalidPolicy      Reason = "invalid_policy"
	ReasonOutsideRequest     Reason = "intent_outside_request"
	ReasonDelegationMismatch Reason = "delegation_mismatch"
	ReasonDelegationExpired  Reason = "delegation_expired"
	ReasonEmptyIntersection  Reason = "empty_intersection"
	ReasonApprovalNeeded     Reason = "approval_required"
	ReasonApprovalMismatch   Reason = "approval_mismatch"
	ReasonApprovalExpired    Reason = "approval_expired"
)

// Intent names the one operation on the one resource the agent means to perform.
type Intent struct {
	Operation string `json:"operation"`
	Resource  string `json:"resource"`
}

// Requested is what the caller asked for, which may be broader than its intent.
// Operations may contain "*"; Resource may be "*" or end in "/*".
type Requested struct {
	Operations []string      `json:"operations"`
	Resource   string        `json:"resource"`
	TTL        time.Duration `json:"ttl"`
	MaxUses    int           `json:"max_uses"`
}

// Request is a versioned authorization request.
type Request struct {
	SchemaVersion string    `json:"schema_version"`
	Delegator     string    `json:"delegator"`
	InstanceID    string    `json:"instance_id"`
	Intent        *Intent   `json:"intent"`
	Requested     Requested `json:"requested"`
	// Justification is context for reviewers. It never adds authority.
	Justification string `json:"justification,omitempty"`
}

// Rule permits one operation on a resource pattern within limits.
type Rule struct {
	Operation        string
	Resource         string // canonical resource, optionally ending in "/*"
	MaxTTL           time.Duration
	MaxUses          int
	RequiresApproval bool
}

// Delegation is the verified authority a delegator gave one instance.
type Delegation struct {
	Delegator  string
	InstanceID string
	ExpiresAt  time.Time
	Rules      []Rule
}

// Policy holds the layers that must all permit an intent.
type Policy struct {
	Version        string
	AgentCeiling   []Rule // registered capability ceiling
	Delegation     Delegation
	ResourcePolicy []Rule
}

// Scope is the canonical form of effective authority. Issuers, resource
// verifiers and runners must all use it.
type Scope struct {
	Delegator     string        `json:"delegator"`
	InstanceID    string        `json:"instance_id"`
	Operation     string        `json:"operation"`
	Resource      string        `json:"resource"`
	TTL           time.Duration `json:"ttl"`
	MaxUses       int           `json:"max_uses"`
	PolicyVersion string        `json:"policy_version"`
}

// Digest identifies the exact scope. Approvals bind to it.
func (s Scope) Digest() string {
	// Marshalling a struct of strings and integers cannot fail, and field order
	// is fixed by the type.
	encoded, _ := json.Marshal(s)
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Permits reports whether an instance may perform an operation on a resource
// under this scope. Matching is exact. Expiry and use counts are the
// verifier's responsibility.
func (s Scope) Permits(instanceID, operation, resource string) bool {
	return s.InstanceID != "" && s.InstanceID == instanceID &&
		s.Operation != "" && s.Operation == operation &&
		s.Resource != "" && s.Resource == resource
}

// Approval is a verified human approval of one exact scope.
type Approval struct {
	ApprovedBy  string
	InstanceID  string
	ScopeDigest string
	ExpiresAt   time.Time
}

// Decision is the result of evaluating a request.
type Decision struct {
	Outcome Outcome `json:"outcome"`
	Reason  Reason  `json:"reason,omitempty"`
	Detail  string  `json:"detail,omitempty"`
	// Scope is the granted scope, or for require_approval the scope to approve.
	Scope    *Scope    `json:"scope,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
	// Reductions names the requested fields that were narrowed.
	Reductions []string `json:"reductions,omitempty"`
}

var (
	operationPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	schemePattern    = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
	authorityPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	segmentPattern   = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// ValidateResource accepts only the canonical form
// "scheme://authority/segment[/segment...]". It never normalizes: queries,
// fragments, percent-encoding, wildcards, dot or empty segments and trailing
// slashes are all rejected as ambiguous.
func ValidateResource(resource string) error {
	return validateCanonical(resource, 1)
}

func validateCanonical(resource string, minSegments int) error {
	scheme, rest, found := strings.Cut(resource, "://")
	if !found || !schemePattern.MatchString(scheme) {
		return fmt.Errorf("resource %q needs a lowercase scheme", resource)
	}
	parts := strings.Split(rest, "/")
	if !authorityPattern.MatchString(parts[0]) || len(parts)-1 < minSegments {
		return fmt.Errorf("resource %q needs a lowercase authority and a path", resource)
	}
	for _, segment := range parts[1:] {
		if segment == "." || segment == ".." || !segmentPattern.MatchString(segment) {
			return fmt.Errorf("resource %q has an ambiguous path segment %q", resource, segment)
		}
	}
	return nil
}

// validPattern accepts a canonical resource, or a prefix ending in "/*" which
// may be as short as "scheme://authority/*".
func validPattern(pattern string) bool {
	if base, wildcard := strings.CutSuffix(pattern, "/*"); wildcard {
		return validateCanonical(base, 0) == nil
	}
	return ValidateResource(pattern) == nil
}

// covers reports whether a pattern includes a canonical resource.
func covers(pattern, resource string) bool {
	if base, wildcard := strings.CutSuffix(pattern, "/*"); wildcard {
		return strings.HasPrefix(resource, base+"/")
	}
	return pattern == resource
}

type limits struct {
	ttl      time.Duration
	uses     int
	approval bool
}

// restrict applies one layer. When several rules match, the tightest limit wins
// and any approval requirement applies, so rule order never matters.
func (l *limits) restrict(rules []Rule, intent Intent) (matched, valid bool) {
	for _, rule := range rules {
		if !operationPattern.MatchString(rule.Operation) || !validPattern(rule.Resource) || rule.MaxTTL < time.Second || rule.MaxUses < 1 {
			return false, false
		}
		if rule.Operation != intent.Operation || !covers(rule.Resource, intent.Resource) {
			continue
		}
		matched = true
		l.ttl = min(l.ttl, rule.MaxTTL)
		l.uses = min(l.uses, rule.MaxUses)
		l.approval = l.approval || rule.RequiresApproval
	}
	return matched, true
}

func deny(reason Reason, format string, args ...any) Decision {
	return Decision{Outcome: Deny, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Evaluate returns the decision for a request at time now. approval may be nil.
func Evaluate(request Request, policy Policy, approval *Approval, now time.Time) Decision {
	if request.SchemaVersion != SchemaVersion {
		return deny(ReasonUnknownSchema, "schema version %q is not supported; use %q", request.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(request.Delegator) == "" || strings.TrimSpace(request.InstanceID) == "" {
		return deny(ReasonMissingIdentity, "delegator and instance_id are required")
	}
	if request.Intent == nil || request.Intent.Operation == "" || request.Intent.Resource == "" {
		return deny(ReasonMissingIntent, "intent needs an operation and a resource")
	}
	intent := *request.Intent
	if !operationPattern.MatchString(intent.Operation) {
		return deny(ReasonInvalidOperation, "operation %q is not a dotted lowercase name", intent.Operation)
	}
	if err := ValidateResource(intent.Resource); err != nil {
		return deny(ReasonAmbiguousResource, "%v", err)
	}
	asked := request.Requested
	if len(asked.Operations) == 0 || asked.TTL < time.Second || asked.MaxUses < 1 ||
		(asked.Resource != "*" && !validPattern(asked.Resource)) {
		return deny(ReasonInvalidRequest, "requested scope needs operations, a resource, a ttl of at least 1s and max_uses of at least 1")
	}
	operationAsked := false
	for _, operation := range asked.Operations {
		operationAsked = operationAsked || operation == "*" || operation == intent.Operation
	}
	if !operationAsked || (asked.Resource != "*" && !covers(asked.Resource, intent.Resource)) {
		return deny(ReasonOutsideRequest, "intent is not part of the requested scope")
	}
	if policy.Version == "" {
		return deny(ReasonInvalidPolicy, "policy has no version")
	}
	delegation := policy.Delegation
	if delegation.Delegator != request.Delegator || delegation.InstanceID != request.InstanceID {
		return deny(ReasonDelegationMismatch, "delegation is for a different delegator or instance")
	}
	if !now.Before(delegation.ExpiresAt) {
		return deny(ReasonDelegationExpired, "delegation has expired")
	}

	effective := limits{ttl: asked.TTL, uses: asked.MaxUses}
	for _, layer := range []struct {
		name  string
		rules []Rule
	}{
		{"agent ceiling", policy.AgentCeiling},
		{"delegation", delegation.Rules},
		{"resource policy", policy.ResourcePolicy},
	} {
		matched, valid := effective.restrict(layer.rules, intent)
		if !valid {
			return deny(ReasonInvalidPolicy, "%s contains an invalid rule", layer.name)
		}
		if !matched {
			return deny(ReasonEmptyIntersection, "%s does not permit %s on %s", layer.name, intent.Operation, intent.Resource)
		}
	}

	scope := Scope{
		Delegator:     request.Delegator,
		InstanceID:    request.InstanceID,
		Operation:     intent.Operation,
		Resource:      intent.Resource,
		TTL:           effective.ttl,
		MaxUses:       effective.uses,
		PolicyVersion: policy.Version,
	}
	notAfter := now.Add(scope.TTL)
	if delegation.ExpiresAt.Before(notAfter) {
		notAfter = delegation.ExpiresAt
	}

	var reductions []string
	if len(asked.Operations) != 1 || asked.Operations[0] != scope.Operation {
		reductions = append(reductions, "operations")
	}
	if asked.Resource != scope.Resource {
		reductions = append(reductions, "resource")
	}
	if scope.TTL < asked.TTL || notAfter.Before(now.Add(asked.TTL)) {
		reductions = append(reductions, "ttl")
	}
	if scope.MaxUses < asked.MaxUses {
		reductions = append(reductions, "max_uses")
	}

	decision := Decision{Outcome: Allow, Scope: &scope, NotAfter: notAfter, Reductions: reductions}
	if len(reductions) > 0 {
		decision.Outcome = AllowReduced
	}
	if effective.approval {
		var reason Reason
		switch {
		case approval == nil || approval.ApprovedBy == "":
			reason = ReasonApprovalNeeded
		case approval.InstanceID != scope.InstanceID || approval.ScopeDigest != scope.Digest():
			reason = ReasonApprovalMismatch
		case !now.Before(approval.ExpiresAt):
			reason = ReasonApprovalExpired
		}
		if reason != "" {
			decision.Outcome, decision.Reason, decision.NotAfter = RequireApproval, reason, time.Time{}
		}
	}
	return decision
}
