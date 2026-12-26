package authz

import (
	"fmt"
	"net/url"
	"strings"

	"bap-controlplane/pkg/types"
)

// resourceWithin reports whether a grant for granted covers requested.
//
// A plain resource covers only itself. Descendants and query strings require
// an explicit trailing "*". Anything other
// than an exact match is refused when the requested path has dot segments.
func resourceWithin(granted, requested string) bool {
	if granted == "*" || granted == requested {
		return true
	}
	if hasDotSegment(requested) {
		return false
	}
	if strings.HasSuffix(granted, "*") {
		return strings.HasPrefix(requested, strings.TrimSuffix(granted, "*"))
	}
	return false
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
	actLower := strings.ToLower(strings.TrimSpace(action))
	for _, s := range scopes {
		if s == "*" || strings.EqualFold(s, action) || (strings.HasSuffix(s, "*") && strings.HasPrefix(action, strings.TrimSuffix(s, "*"))) {
			return true
		}
		if s == "api:read" && (strings.HasSuffix(actLower, ".read") || actLower == "http:get" || actLower == "http:head" || actLower == "http:options") {
			return true
		}
		if s == "api:write" && (strings.HasSuffix(actLower, ".write") || strings.HasSuffix(actLower, ".update") || strings.HasSuffix(actLower, ".transfer") ||
			actLower == "http:post" || actLower == "http:put" || actLower == "http:patch" || actLower == "http:delete") {
			return true
		}
	}
	return false
}

// checkActionPermitted refuses a named action that the scopes do not cover. The caller names the
// action and consumption trusts it over scopes, so it is checked when the grant is made.
func checkActionPermitted(scopes []string, action string) error {
	if action == "" || scopesCoverAction(scopes, action) {
		return nil
	}
	return fmt.Errorf("action %q is outside the permitted scopes", action)
}

func isResourceScope(scope string) bool {
	s := strings.TrimSpace(scope)
	return strings.Contains(s, "://") || strings.HasPrefix(s, "/") || strings.HasPrefix(strings.ToLower(s), "resource:")
}

// resourceLimits returns the resources a set of scopes restricts its holder to, or nil if it
// restricts none.
func resourceLimits(scopes []string) []string {
	var limits []string
	for _, s := range scopes {
		if s == "*" {
			return nil
		}
		if isResourceScope(s) {
			limits = append(limits, strings.TrimPrefix(s, "resource:"))
		}
	}
	return limits
}

// checkWithinLimits refuses a named resource that falls outside every limit.
func checkWithinLimits(limits []string, resource string) error {
	res := strings.TrimSpace(resource)
	if res == "" || len(limits) == 0 {
		return nil
	}
	for _, limit := range limits {
		if resourceWithin(limit, res) {
			return nil
		}
	}
	return fmt.Errorf("resource %q is outside the permitted resource scopes", resource)
}

func isCredentialResource(resource string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(resource)), "credential://")
}

// checkResourcePermitted refuses a bounded resource when the registration restricts resources
// or when a credential:// resource is requested without an explicit credential:// or * scope.
func checkResourcePermitted(scopes []string, resource string) error {
	res := strings.TrimSpace(resource)
	if res == "" {
		return nil
	}
	for _, s := range scopes {
		if s == "*" {
			return nil
		}
	}
	limits := resourceLimits(scopes)
	if isCredentialResource(res) && len(limits) == 0 {
		return fmt.Errorf("resource %q is outside the permitted credential scopes", resource)
	}
	return checkWithinLimits(limits, res)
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

// CheckPermittedTarget reports why the registered scopes would refuse a grant for this operation.
func CheckPermittedTarget(scopes []string, action, resource string) error {
	if err := checkActionPermitted(scopes, action); err != nil {
		return err
	}
	return checkResourcePermitted(scopes, resource)
}

// CheckBoundedTarget reports why a host with these scopes may not perform action on resource.
func CheckBoundedTarget(scopes []string, action, resource string) error {
	return checkBoundedTarget(scopes, action, resource)
}
