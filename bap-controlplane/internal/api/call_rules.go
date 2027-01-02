package api

// Limits on the fields of one call, and one-call approval (backlog B19, B20, B21).
//
// BAP_CALL_RULES_FILE names the fields that matter for an operation:
//
//	{"rules": [{"action": "orders.refund", "resource": "/orders/*/refund",
//	  "fields": {"amount":   {"type": "number", "max": 100},
//	             "currency": {"type": "string", "allowed": ["USD"]},
//	             "account":  {"type": "string", "allowed": ["acct-1"]}},
//	  "approve_each_time": true, "other_person": true}]}
//
// For an MCP tool the action is "mcp:<tool>" and the resource is the MCP server's URL. "key_bound_only"
// keeps a tool away from MCP clients that can only hold a bearer token.
//
// The rules are read for each call, so a change takes effect at once, and rules that cannot be read
// refuse the call. An administrator can move the file's rules into the console; the console's then win.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"bap-controlplane/internal/setup"
	"bap-controlplane/internal/writeapproval"
	"bap-controlplane/pkg/types"
)

type fieldRule struct {
	Type    string      `json:"type"` // "number" or "string"
	Max     json.Number `json:"max,omitempty"`
	Allowed []string    `json:"allowed,omitempty"`
}

type callRule struct {
	Action          string               `json:"action"`
	Resource        string               `json:"resource,omitempty"` // "*" is one path segment; empty is any
	Fields          map[string]fieldRule `json:"fields,omitempty"`
	ApproveEachTime bool                 `json:"approve_each_time,omitempty"`
	OtherPerson     bool                 `json:"other_person,omitempty"`
	KeyBoundOnly    bool                 `json:"key_bound_only,omitempty"`
}

// A plain decimal: no sign, no exponent, and short enough to compare cheaply.
var amountPattern = regexp.MustCompile(`^[0-9]{1,15}(\.[0-9]{1,8})?$`)

func callRulesFile() string { return strings.TrimSpace(os.Getenv("BAP_CALL_RULES_FILE")) }

// parseCallRules reads rules from the file or from the console. Both are checked the same way.
func parseCallRules(raw []byte) ([]callRule, error) {
	var doc struct {
		Rules []callRule `json:"rules"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("call rules are not valid: %w", err)
	}
	for _, rule := range doc.Rules {
		for name, f := range rule.Fields {
			if f.Type != "string" && (f.Type != "number" || !amountPattern.MatchString(f.Max.String())) {
				return nil, fmt.Errorf(`call rules: field %q needs type "string", or type "number" with a max`, name)
			}
		}
		if _, err := path.Match(rule.Resource, ""); err != nil {
			return nil, fmt.Errorf("call rules: bad resource pattern %q", rule.Resource)
		}
	}
	return doc.Rules, nil
}

// callRules returns every rule in force: the console's, or else the file's.
func (s *Server) callRules() ([]callRule, error) {
	switch source, file := s.setupSource(setup.CallRules); source {
	case "console":
		section, _ := s.setup.Get(setup.CallRules)
		return parseCallRules(section.Data)
	case "file":
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("call rules cannot be read: %w", err)
		}
		return parseCallRules(raw)
	}
	return nil, nil
}

// matchingCallRules returns the rules for one operation. A query string is not part of the resource.
func (s *Server) matchingCallRules(action, resource string) ([]callRule, error) {
	rules, err := s.callRules()
	if err != nil {
		return nil, err
	}
	resource, _, _ = strings.Cut(resource, "?")
	var out []callRule
	for _, rule := range rules {
		if !strings.EqualFold(rule.Action, action) {
			continue
		}
		if ok, _ := path.Match(rule.Resource, resource); rule.Resource != "" && !ok {
			continue
		}
		out = append(out, rule)
	}
	return out, nil
}

// checkCallFields compares the call's fields with the rules and returns what an approver is shown.
func checkCallFields(rules []callRule, raw string) (string, error) {
	fields := map[string]any{}
	if raw != "" {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&fields); err != nil {
			return "", fmt.Errorf("the call's fields are not a JSON object")
		}
	}
	shown := map[string]string{}
	for _, rule := range rules {
		for name, f := range rule.Fields {
			switch value := fields[name].(type) {
			case json.Number:
				if f.Type != "number" {
					return "", fmt.Errorf("field %q has the wrong type", name)
				}
				if !amountPattern.MatchString(value.String()) {
					return "", fmt.Errorf("field %q must be a plain number that is not negative", name)
				}
				got, _ := new(big.Rat).SetString(value.String())
				limit, _ := new(big.Rat).SetString(f.Max.String())
				if got.Cmp(limit) > 0 {
					return "", fmt.Errorf("field %q is over the limit of %s", name, f.Max)
				}
				shown[name] = value.String()
			case string:
				if f.Type != "string" || value == "" {
					return "", fmt.Errorf("field %q has the wrong type", name)
				}
				if len(f.Allowed) > 0 && !slices.Contains(f.Allowed, value) {
					return "", fmt.Errorf("field %q holds a value the rule does not allow", name)
				}
				shown[name] = fmt.Sprintf("%q", value)
			case nil:
				return "", fmt.Errorf("field %q is required", name)
			default:
				return "", fmt.Errorf("field %q has the wrong type", name)
			}
		}
	}
	parts := make([]string, 0, len(shown))
	for name, value := range shown {
		parts = append(parts, name+"="+value)
	}
	sort.Strings(parts)
	return strings.Join(parts, " "), nil
}

func approvesEachTime(rules []callRule) (each, otherPerson bool) {
	for _, r := range rules {
		each = each || r.ApproveEachTime
		otherPerson = otherPerson || (r.ApproveEachTime && r.OtherPerson)
	}
	return each, otherPerson
}

func writeCallRefusal(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "call_refused", "message": message})
}

// approvedOrAsked reports whether a person has approved exactly this call. If not it records the
// request and writes the refusal. It spends nothing.
func (s *Server) approvedOrAsked(w http.ResponseWriter, op writeapproval.Operation) bool {
	if s.writeApprovals.Approved(op) {
		return true
	}
	pending, err := s.writeApprovals.Open(op)
	if err != nil {
		writeError(w, http.StatusForbidden, "Approval unavailable: "+err.Error())
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error":             "write_approval_required",
		"write_approval_id": pending.ID,
		"status":            pending.Status,
		"review_url":        "/dashboard/#inbox",
		"message":           "A person must approve this call before it runs",
	})
	return false
}

// gateCall applies the call rules and the degraded-write rule (ADR-011) before a grant use is spent.
// When it says ok the caller spends the use and then calls done with the grant ID, or with "" if the
// use failed: the approval and the grant use are spent together, or neither is.
func (s *Server) gateCall(w http.ResponseWriter, token, action, resource, digest, fields string) (done func(grantID string), ok bool) {
	return s.gateCallAs(w, token, "", action, resource, digest, fields)
}

// gateCallAs is gateCall where noSession names the approval's session for a grant that has none. A
// grant made afresh for each call would otherwise never match its own approval.
func (s *Server) gateCallAs(w http.ResponseWriter, token, noSession, action, resource, digest, fields string) (done func(grantID string), ok bool) {
	nothing := func(string) {}
	source, _ := s.setupSource(setup.CallRules)
	rulesOn, degradedOn := source != "none", s.degradedWriteEnforced()
	if !rulesOn && !degradedOn {
		return nothing, true
	}
	claims, err := s.minter.Verify(token)
	if err != nil || claims == nil {
		return nothing, true // spending the use returns the ordinary token error
	}
	effAction, effResource := firstNonEmpty(action, claims.Action), firstNonEmpty(resource, claims.Resource)

	rules, err := s.matchingCallRules(effAction, effResource)
	if err != nil {
		writeCallRefusal(w, err.Error())
		return nil, false
	}
	detail, err := checkCallFields(rules, fields)
	if err != nil {
		writeCallRefusal(w, err.Error())
		return nil, false
	}
	marked, otherPerson := approvesEachTime(rules)
	degraded := degradedOn && claims.Containment.Effective() == types.ContainmentNone && isWriteAction(action, claims.Action)
	if !marked && !degraded {
		return nothing, true
	}
	if digest == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "write_approval_required",
			"message": "An approved call requires a request_digest",
		})
		return nil, false
	}

	// A grant without an instance or session still needs an approvable identity. The prefixes keep
	// these apart from real IDs; a sessionless approval holds only for the grant that asked.
	op := writeapproval.Operation{
		Subject:     claims.Sub,
		InstanceID:  firstNonEmpty(claims.InstanceID, "agent:"+claims.Sub),
		SessionID:   firstNonEmpty(claims.SessionID, noSession, "grant:"+claims.GrantID),
		UserEmail:   claims.UserEmail,
		Action:      effAction,
		Resource:    recordedResource(effResource),
		Digest:      digest,
		Detail:      detail,
		OtherPerson: otherPerson,
	}
	s.callMu.Lock()
	if !s.approvedOrAsked(w, op) {
		s.callMu.Unlock()
		return nil, false
	}
	return func(grantID string) {
		defer s.callMu.Unlock()
		if grantID != "" {
			_, _ = s.writeApprovals.Use(op, grantID)
		}
	}, true
}
