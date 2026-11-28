package main

import (
	"fmt"
	"strings"
)

// checkScopes applies a grant's scopes to whatever the grant does not name outright. It follows
// ConsumeWithDetails in bap-controlplane/internal/authz/grants.go, so that offline verification
// accepts no grant that consumption would refuse for its scopes. As there, a grant without any
// scope is limited only by the resource it names.
//
// The messages put the requested value after a colon, which keeps it out of recordedReason.
func checkScopes(claims *TokenClaims, action, resource string) error {
	if claims.Action == "" && action != "" && len(claims.Scopes) > 0 && !scopesCoverAction(claims.Scopes, action) {
		return fmt.Errorf("grant scope does not authorize the requested action: %q", action)
	}
	if claims.Resource == "" && resource != "" && !scopesCoverResource(claims.Scopes, resource) {
		return fmt.Errorf("grant scope does not authorize the requested resource: %q", resource)
	}
	if claims.Resource == "" && resource != "" && len(claims.ResourceLimits) > 0 && !withinLimits(claims.ResourceLimits, resource) {
		return fmt.Errorf("grant scope does not authorize the requested resource: %q", resource)
	}
	return nil
}

// withinLimits reports whether a resource is one the registration is limited to, or lies beneath
// one. A path beneath may not climb back out.
func withinLimits(limits []string, resource string) bool {
	for _, limit := range limits {
		if scopeMatches(limit, resource) {
			return true
		}
		beneath := strings.TrimSuffix(limit, "/")
		if !strings.Contains(resource, "..") && (strings.HasPrefix(resource, beneath+"/") || strings.HasPrefix(resource, beneath+"?")) {
			return true
		}
	}
	return false
}

// scopeMatches reports whether a scope is "*", names the value, or is a prefix ending in "*".
func scopeMatches(scope, value string) bool {
	return scope == "*" || strings.EqualFold(scope, value) ||
		(strings.HasSuffix(scope, "*") && strings.HasPrefix(value, strings.TrimSuffix(scope, "*")))
}

func scopesCoverAction(scopes []string, action string) bool {
	actLower := strings.ToLower(strings.TrimSpace(action))
	for _, scope := range scopes {
		if scopeMatches(scope, action) {
			return true
		}
		if scope == "api:read" && (strings.HasSuffix(actLower, ".read") || actLower == "http:get" || actLower == "http:head" || actLower == "http:options") {
			return true
		}
		if scope == "api:write" && (strings.HasSuffix(actLower, ".write") || strings.HasSuffix(actLower, ".update") || strings.HasSuffix(actLower, ".transfer") ||
			actLower == "http:post" || actLower == "http:put" || actLower == "http:patch" || actLower == "http:delete") {
			return true
		}
	}
	return false
}

func scopesCoverResource(scopes []string, resource string) bool {
	for _, scope := range scopes {
		if scopeMatches(scope, resource) {
			return true
		}
		if (scope == "api:read" || scope == "api:write") && strings.HasPrefix(resource, "/api/") {
			return true
		}
	}
	return false
}
