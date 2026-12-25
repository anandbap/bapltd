package authz

import (
	"errors"
	"fmt"
	"os"
)

// BrokerMediated reports whether BAP, not the agent, obtains authority: grants are issued
// automatically where policy permits and otherwise a human is asked (BAP-1108). Setting
// BAP_ZSP_AUTO_GRANTS=0 restores the manual flow, in which agents submit authorize requests.
func BrokerMediated() bool { return os.Getenv("BAP_ZSP_AUTO_GRANTS") != "0" }

// RaisesApprovalRequest reports whether a refused command should become a pending human approval.
// resources[i] is what grant verification requires for checks[i] (see EvaluateApprovalScope).
//
// A policy denial never does. An approval-tier action always does. In broker-mediated mode so does a
// command that policy allows but that has no usable grant and was not granted automatically, provided
// everything it touches is inside the workspace boundary. Without this such a command is a dead end.
func RaisesApprovalRequest(policy *PermissionPolicy, checks []ZSPActionCheck, resources []string, decision PolicyEvaluation, err error) bool {
	if len(decision.Denied) > 0 || errors.Is(err, ErrSessionNotOwned) {
		return false
	}
	if len(decision.NeedsApproval) > 0 || errors.Is(err, ErrHighRiskApprovalRequired) {
		return true
	}
	if !BrokerMediated() || policy == nil || len(checks) == 0 || len(resources) != len(checks) {
		return false
	}
	if !errors.Is(err, ErrZeroStandingPrivilegeViolation) && !errors.Is(err, ErrGrantExpired) &&
		!errors.Is(err, ErrGrantBurned) && !errors.Is(err, ErrActionNotGranted) {
		return false
	}
	for i, check := range checks {
		if check.EscapesWorkspace || !policy.InBoundary(resources[i]) {
			return false
		}
	}
	return true
}

// ApprovalRefusalReason explains a refusal for which a pending request was raised.
func ApprovalRefusalReason(decision PolicyEvaluation, actions string, err error) string {
	need := FormatPairs(decision.NeedsApproval)
	if len(decision.NeedsApproval) == 0 {
		need = actions + " has no usable permit and is not permitted automatically"
	}
	return fmt.Sprintf("ZeroStandingPrivilegeViolation: HumanApprovalRequired: %s (current permits refused this call: %v)", need, err)
}

// UngrantableNativeSuggestion is the guidance for ErrNativeUngrantable, in either grant mode.
func UngrantableNativeSuggestion(err error, actions string) string {
	return fmt.Sprintf("BAP BOUNDARY: %s refused: %v. No approval request was raised, because approving could not change this; there is no command to run. "+
		"AGENT: stop and tell the developer; do not retry or work around it.", actions, err)
}

// PolicyDenialSuggestion is the guidance for a deny rule. subject names what was refused.
func PolicyDenialSuggestion(denied, subject string) string {
	return fmt.Sprintf("BAP POLICY DENIAL: %s. %s permanently denied by policy. No person can approve this and there is no command to run; only a change to the signed policy would allow it. "+
		"AGENT: stop and tell the developer; do not retry, request authorization or use another tool.", denied, subject)
}

// AgentRefusalSuggestion is the guidance for a refusal that raised no request.
func AgentRefusalSuggestion(err error, principal, sessionID, goal, actions string, checkCount int) string {
	if !BrokerMediated() {
		return FormatZSPAgentSuggestion(principal, sessionID, goal, actions, checkCount)
	}
	return fmt.Sprintf("BAP did not authorize %s and raised no approval request: %v. There is nothing to approve and no command to run. "+
		"AGENT: stop and tell the developer which command was refused and why. "+
		"Do NOT run bapedge zsp authorize, and do not retry the command another way.", actions, err)
}
