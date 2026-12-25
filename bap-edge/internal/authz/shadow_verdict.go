package authz

import (
	"errors"
	"fmt"
)

// ShadowVerdict is the decision enforcement would have reached for operations that have no grant:
// denied by policy, impossible to approve, held for human approval, or refused. It is for the
// record only. No approval request is raised, so nobody is asked to act on it.
//
// err is what AuthorizeSessionCommandBatch or the native check returned, after it tried to obtain
// a grant as it does under enforcement.
func ShadowVerdict(zspDir, sessionID, client, workspaceRoot string, checks []ZSPActionCheck, err error) string {
	var policy *PermissionPolicy
	if _, _, _, secret, sErr := EnsureSessionPrincipal(zspDir, sessionID, client); sErr == nil {
		policy, _ = LoadPermissionPolicy(zspDir, secret)
	}
	if policy == nil {
		return fmt.Sprintf("ZeroStandingPrivilegeViolation: would refuse, and no signed policy could be read: %v", err)
	}
	actions, resources, decision := EvaluateApprovalScope(policy, checks, workspaceRoot, sessionID)
	switch {
	case len(decision.Denied) > 0:
		return fmt.Sprintf("ZeroStandingPrivilegeViolation: BAP Policy Denied: %s", FormatPairs(decision.Denied))
	case errors.Is(err, ErrHandoff):
		return fmt.Sprintf("BAP HANDOFF: would hand to a person (HumanApprovalRequired): %s", SummarizeZSPActions(checks))
	case errors.Is(err, ErrNativeUngrantable):
		return fmt.Sprintf("ZeroStandingPrivilegeViolation: no approval could authorize this: %v", err)
	case RaisesApprovalRequest(policy, checks, resources, decision, err):
		return fmt.Sprintf("%s; would request actions=%v resources=%v",
			ApprovalRefusalReason(decision, SummarizeZSPActions(checks), err), actions, resources)
	}
	return fmt.Sprintf("ZeroStandingPrivilegeViolation: would refuse without an approval request: %v", err)
}
