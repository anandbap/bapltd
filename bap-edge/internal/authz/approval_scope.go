package authz

import (
	"fmt"

	"bap-edge/pkg/types"
)

// EvaluateApprovalScope returns what a pending approval must name for checks, and the policy
// decision for raising it. resources[i] is exactly what grant verification will require for
// checks[i], so the developer approves the scope that is enforced and the retry can match it.
//
// Policy is also evaluated against the workspace view of each check and against its own target, so
// naming the verified resource never drops a denial or an approval requirement.
func EvaluateApprovalScope(policy *PermissionPolicy, checks []ZSPActionCheck, workspaceRoot, sessionID string) (actions, resources []string, decision PolicyEvaluation) {
	actions = make([]string, 0, len(checks))
	resources = make([]string, 0, len(checks))
	workspaceView := make([]string, 0, len(checks))
	for _, c := range checks {
		actions = append(actions, c.Action)
		resources = append(resources, resolveZSPCheckResource(c, workspaceRoot, sessionID))
		broad := c.CanonicalResource
		if broad == "" || !c.EscapesWorkspace {
			broad = "workspace://current"
		}
		workspaceView = append(workspaceView, broad)
	}
	decision = policy.Evaluate(actions, resources)
	broadDecision := policy.Evaluate(actions, workspaceView)
	if len(decision.Denied) == 0 {
		decision.Denied = broadDecision.Denied
	}
	if len(decision.NeedsApproval) == 0 {
		decision.NeedsApproval = broadDecision.NeedsApproval
	}
	// A rule that names a target must still deny when the grant is expressed more broadly.
	for _, c := range checks {
		if len(decision.Denied) == 0 && c.CanonicalResource != "" {
			decision.Denied = policy.Evaluate([]string{c.Action}, []string{c.CanonicalResource}).Denied
		}
	}
	return actions, resources, decision
}

// NativeApprovalRefusal says why a refused native tool call must not become an approval request.
// When the grant has to name a broader resource than the target, it is not tied to the file the
// developer saw, so protected and credential targets never raise a request.
func NativeApprovalRefusal(target, targetResource, grantResource, workspaceRoot string) error {
	if grantResource == targetResource {
		return nil
	}
	canonical := ResolveCanonicalPath(target, workspaceRoot)
	if LooksLikeCredentialPath(target) || isCredentialStorePath(canonical) ||
		IsBAPAuthorityPath(target) || IsBAPAuthorityPath(canonical) || nativeProtectedTarget(canonical) ||
		ValidateNonReliance(&types.PermissionPlan{RequestedResources: []string{targetResource}}) != nil {
		return fmt.Errorf("%w: native target is a protected asset or credential store", ErrResourceNotGranted)
	}
	return nil
}
