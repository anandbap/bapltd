package authz

import (
	"fmt"
	"net/url"
	"strings"

	"bap-controlplane/pkg/types"
)

// resourceWithin reports whether a grant for granted covers requested.
//
// A plain resource covers itself, anything beneath it ("/issues/1/comments")
// and its query strings, but not a sibling that merely shares a prefix
// ("/issues/10"). Only a trailing "*" matches by raw prefix. Anything other
// than an exact match is refused when the requested path has dot segments.
func resourceWithin(granted, requested string) bool {
	if granted == "*" || strings.EqualFold(granted, requested) {
		return true
	}
	if hasDotSegment(requested) {
		return false
	}
	if strings.HasSuffix(granted, "*") {
		return strings.HasPrefix(requested, strings.TrimSuffix(granted, "*"))
	}
	base := strings.TrimSuffix(granted, "/")
	return strings.HasPrefix(requested, base+"/") || strings.HasPrefix(requested, base+"?")
}

// hasDotSegment reports whether the path part of a resource contains "." or
// "..", including percent-encoded forms. Undecodable input counts as unsafe.
func hasDotSegment(resource string) bool {
	path, _, _ := strings.Cut(resource, "?")
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return true
	}
	for _, segment := range strings.FieldsFunc(decoded, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// checkBoundedTarget refuses an action of "*", or a resource that covers
// everything, unless the permitted scopes are themselves "*".
func checkBoundedTarget(permitted []string, action, resource string) error {
	for _, scope := range permitted {
		if scope == "*" {
			return nil
		}
	}
	if strings.TrimSpace(action) == "*" {
		return fmt.Errorf("unbounded action %q is not permitted", action)
	}
	if trimmed := strings.TrimSpace(resource); trimmed != "" && strings.Trim(trimmed, "*/") == "" {
		return fmt.Errorf("unbounded resource %q is not permitted", resource)
	}
	return nil
}

// scopesCoverAction reports whether any scope covers an action: "*", the action itself, a prefix
// ending in "*", or api:read and api:write for the operations they stand for.
func scopesCoverAction(scopes []string, action string) bool {
	for _, s := range scopes {
		if s == "*" || strings.EqualFold(s, action) || (strings.HasSuffix(s, "*") && strings.HasPrefix(action, strings.TrimSuffix(s, "*"))) {
			return true
		}
		if (s == "api:read" && strings.HasSuffix(action, ".read")) || (s == "api:write" && (strings.HasSuffix(action, ".write") || strings.HasSuffix(action, ".update") || strings.HasSuffix(action, ".transfer"))) {
			return true
		}
	}
	return false
}

// checkActionPermitted refuses a named action that the scopes do not cover. The caller names the
// action and consumption trusts it over scopes, so it is checked when the grant is made. Resources
// are not checked: registrations list actions and seldom resources.
func checkActionPermitted(scopes []string, action string) error {
	if action == "" || scopesCoverAction(scopes, action) {
		return nil
	}
	return fmt.Errorf("action %q is outside the permitted scopes", action)
}

// attenuateConstraints keeps a delegated grant within its parent's limits. A
// grant without an explicit use limit is single-use. Consumption separately holds
// parent and children to one shared use budget (see UseBudget).
func attenuateConstraints(parent, child *types.GrantConstraints) (*types.GrantConstraints, error) {
	parentUses, parentAmount := 1, 0
	if parent != nil {
		if parent.MaxUses > 0 {
			parentUses = parent.MaxUses
		}
		parentAmount = parent.MaxAmount
	}
	var out types.GrantConstraints
	if child != nil {
		out = *child
	}
	if out.MaxUses > parentUses {
		return nil, fmt.Errorf("PrivilegeEscalationBlocked: child max_uses %d exceeds parent limit %d", out.MaxUses, parentUses)
	}
	if parentAmount > 0 {
		if out.MaxAmount > parentAmount {
			return nil, fmt.Errorf("PrivilegeEscalationBlocked: child max_amount %d exceeds parent limit %d", out.MaxAmount, parentAmount)
		}
		if out.MaxAmount <= 0 {
			out.MaxAmount = parentAmount
		}
	}
	if out == (types.GrantConstraints{}) {
		return nil, nil
	}
	return &out, nil
}
