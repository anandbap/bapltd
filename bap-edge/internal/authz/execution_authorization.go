package authz

import (
	"strings"
	"sync"

	"bap-edge/pkg/types"
)

// ExecutionAuthorization carries the operations that one brokered execution already spent a grant
// use on, so the shell running that same script does not charge for them again.
//
// It lives only in the broker's memory. Never serialize it or pass it through the environment:
// a child process must not be able to present one.
type ExecutionAuthorization struct {
	mu        sync.Mutex // pipeline stages run concurrently
	remaining map[string]int
}

// NewExecutionAuthorization records one entry for each check that the consumed grant covers.
// It returns nil, which covers nothing, when no grant was consumed.
func NewExecutionAuthorization(grant *types.TaskGrant, checks []ZSPActionCheck, workspaceRoot, sessionID string) *ExecutionAuthorization {
	if grant == nil {
		return nil
	}
	a := &ExecutionAuthorization{remaining: make(map[string]int, len(checks))}
	for _, c := range checks {
		resource := resolveZSPCheckResource(c, workspaceRoot, sessionID)
		if grantCovers(grant, c.Action, resource) {
			a.remaining[operationKey(c.Action, resource)]++
		}
	}
	return a
}

// Spend reports whether every operation of one command (its argument vector) still has an unused
// entry with the same action and resource, and uses those entries up. It is all or nothing.
func (a *ExecutionAuthorization) Spend(args []string, workspaceRoot, sessionID string) bool {
	if a == nil || len(args) == 0 {
		return false
	}
	// Re-quote so one argument stays one argument, as it did when the broker analyzed the script.
	checks := ResolveZSPCommandChecks(joinArgsQuoted(args), args[0], strings.Join(args[1:], " "), "", "", workspaceRoot)
	need := make(map[string]int, len(checks))
	for _, c := range checks {
		need[operationKey(c.Action, resolveZSPCheckResource(c, workspaceRoot, sessionID))]++
	}
	if len(need) == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, count := range need {
		if a.remaining[key] < count {
			return false
		}
	}
	for key, count := range need {
		a.remaining[key] -= count
	}
	return true
}

// Covers reports whether the brokered execution's grant named this operation, spent or not.
func (a *ExecutionAuthorization) Covers(c ZSPActionCheck, workspaceRoot, sessionID string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.remaining[operationKey(c.Action, resolveZSPCheckResource(c, workspaceRoot, sessionID))]
	return ok
}

func operationKey(action, resource string) string {
	return strings.ToLower(strings.TrimSpace(action)) + "\x00" + resource
}

func grantCovers(grant *types.TaskGrant, action, resource string) bool {
	actionOK := false
	for _, allowed := range grant.AllowedActions {
		actionOK = actionOK || actionMatchesGrant(allowed, action)
	}
	if !actionOK {
		return false
	}
	for _, allowed := range grant.AllowedResources {
		if resourceMatchesGrant(allowed, resource) {
			return true
		}
	}
	return false
}
