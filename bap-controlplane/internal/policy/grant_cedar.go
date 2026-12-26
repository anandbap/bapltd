package policy

// Cedar decides which grants agent instances may be given. The admin's rule list is compiled to
// Cedar permits, and the admin may add their own Cedar policies beside it: a forbid overrides every
// permit. Cedar only narrows; what the host registration does not permit is still refused by the
// minter.
//
// Policies see one request shape:
//
//	context.agent_type  string  the instance's definition, lower case
//	context.action      string  lower case
//	context.resource    string
//	context.assurance   string  what the control plane vouches for about the instance
//	context.subagent    bool    true when another instance started this one
//	context.depth       long    0 for a root instance
//	context.now         long    unix seconds; each rule permits only before its own expiry

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	cedartypes "github.com/cedar-policy/cedar-go/types"
)

const maxGrantCedarText = 64 << 10

// GrantSubject is what the control plane knows about an instance asking for authority. Nothing in it
// may come from the request body.
type GrantSubject struct {
	AgentType string
	Assurance string
	Subagent  bool
	Depth     int
}

// GrantDecider is a compiled rule set. It is immutable and safe for concurrent use.
type GrantDecider struct {
	enforce bool
	custom  bool
	set     *cedar.PolicySet
	err     error // the rules did not compile: every request is refused
}

var cedarStringEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
var cedarPatternEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `*`, `\*`)

func ruleToCedar(r GrantRule) string {
	// Checked at each request, not at compile time: the compiled set is kept until the rules change.
	when := []string{"context.now < " + strconv.FormatInt(r.Until.Unix(), 10)}
	if r.AgentType != "*" {
		when = append(when, `context.agent_type == "`+cedarStringEscaper.Replace(r.AgentType)+`"`)
	}
	if r.Action != "*" {
		when = append(when, `context.action == "`+cedarStringEscaper.Replace(strings.ToLower(r.Action))+`"`)
	}
	if r.Resource != "*" {
		if prefix, wild := strings.CutSuffix(r.Resource, "*"); wild {
			exact := `context.resource == "` + cedarStringEscaper.Replace(r.Resource) + `"`
			under := `(context.resource like "` + cedarPatternEscaper.Replace(prefix) + `*" && !(context.resource like "*..*"))`
			when = append(when, "("+exact+" || "+under+")")
		} else {
			when = append(when, `context.resource == "`+cedarStringEscaper.Replace(r.Resource)+`"`)
		}
	}
	return "permit(principal, action, resource) when { " + strings.Join(when, " && ") + " };\n"
}

// Compile turns the rules into a decider. Callers keep the result; parsing is not per request.
func (g GrantRules) Compile() (*GrantDecider, error) {
	var src strings.Builder
	for _, r := range g.Rules {
		src.WriteString(ruleToCedar(r))
	}
	custom := strings.TrimSpace(g.cedarText())
	if len(custom) > maxGrantCedarText {
		err := fmt.Errorf("%w: Cedar policies are limited to %d bytes", ErrGrantRule, maxGrantCedarText)
		return &GrantDecider{enforce: g.Enforce, err: err}, err
	}
	if custom != "" {
		// Parsed alone first, so a syntax error names a line in the admin's own text.
		if _, err := cedar.NewPolicySetFromBytes("grants.cedar", []byte(custom)); err != nil {
			err = fmt.Errorf("%w: %v", ErrGrantRule, err)
			return &GrantDecider{enforce: g.Enforce, err: err}, err
		}
		src.WriteString(custom)
	}
	set, err := cedar.NewPolicySetFromBytes("grants.cedar", []byte(src.String()))
	if err != nil {
		err = fmt.Errorf("%w: %v", ErrGrantRule, err)
		return &GrantDecider{enforce: g.Enforce, err: err}, err
	}
	return &GrantDecider{enforce: g.Enforce, custom: custom != "", set: set}, nil
}

// Enforced reports whether the rules are switched on.
func (d *GrantDecider) Enforced() bool { return d.enforce }

// Refusal returns why the subject may not be given this operation, or "" when it may.
func (d *GrantDecider) Refusal(sub GrantSubject, action, resource string) string {
	reason, _ := d.decide(sub, action, resource)
	return reason
}

// Unmatched reports that the operation is refused only because no policy permits it: not by a forbid,
// an error or an unnamed target. Only such a refusal may be filled by an approved access.
func (d *GrantDecider) Unmatched(sub GrantSubject, action, resource string) bool {
	_, unmatched := d.decide(sub, action, resource)
	return unmatched
}

func (d *GrantDecider) decide(sub GrantSubject, action, resource string) (reason string, unmatched bool) {
	if !d.enforce {
		return "", false
	}
	// A grant that does not name its operation and target could be used for anything the host
	// may do, which is what the rules exist to prevent.
	if action == "" || resource == "" {
		return "grant rules: a grant must name its action and its resource", false
	}
	if d.err != nil {
		return "grant rules: the policies do not compile, so no grant is issued", false
	}
	// An admin's forbid on a path must not be escapable by spelling the path with "..".
	if d.custom && strings.Contains(resource, "..") {
		return `grant rules: a resource may not contain ".."`, false
	}
	uid := func(kind, id string) cedartypes.EntityUID {
		return cedar.NewEntityUID(cedartypes.EntityType(kind), cedartypes.String(id))
	}
	decision, diag := cedar.Authorize(d.set, cedartypes.EntityMap{}, cedar.Request{
		Principal: uid("Agent", sub.AgentType),
		Action:    uid("Action", "Grant"),
		Resource:  uid("Resource", resource),
		Context: cedar.NewRecord(cedar.RecordMap{
			"agent_type": cedar.String(strings.ToLower(sub.AgentType)),
			"action":     cedar.String(strings.ToLower(action)),
			"resource":   cedar.String(resource),
			"assurance":  cedar.String(sub.Assurance),
			"subagent":   cedar.Boolean(sub.Subagent),
			"depth":      cedar.Long(sub.Depth),
			"now":        cedar.Long(time.Now().Unix()),
		}),
	})
	// Cedar skips a policy that errors. If that policy is a forbid, skipping it would allow.
	if len(diag.Errors) > 0 {
		return "grant rules: a policy failed to evaluate, so the grant is refused: " + diag.Errors[0].Message, false
	}
	if decision == cedar.Allow {
		return "", false
	}
	return fmt.Sprintf("grant rules: agent type %q is not allowed action %q on %q", sub.AgentType, action, resource), len(diag.Reasons) == 0
}

func (g GrantRules) cedarText() string {
	if g.Cedar == nil {
		return ""
	}
	return *g.Cedar
}
