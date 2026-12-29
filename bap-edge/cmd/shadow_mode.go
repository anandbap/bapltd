package cmd

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/pkg/types"
)

func (ec *execContext) shadow() bool { return authz.IsShadowMode(ec.enforcementMode) }

var shadowRecordMu sync.Mutex // pipeline stages record concurrently

// recordShadow notes a refusal that shadow mode let through, keeping every distinct one.
func (ec *execContext) recordShadow(reason string) {
	shadowRecordMu.Lock()
	defer shadowRecordMu.Unlock()
	switch {
	case !ec.shadowDenied || ec.shadowReason == "":
		ec.shadowReason = reason
	case !strings.Contains(ec.shadowReason, reason):
		ec.shadowReason += "; " + reason
	}
	ec.shadowDenied = true
}

// policyDecisionFor says what policy wanted for a request, independently of the enforcement mode:
// "allow", "approval_required" or "deny". decision is what actually happened.
func policyDecisionFor(decision, reason, approvedBy string, shadowDenied bool, shadowReason string) string {
	// One command can collect several reasons. An outright refusal outranks a request for approval:
	// approving would not have made it run.
	onlyNeedsApproval := func(why string) bool {
		return strings.Contains(why, "HumanApprovalRequired") &&
			!strings.Contains(why, "BAP POLICY DENIAL") && !strings.Contains(why, "Security Invariant Violation")
	}
	if shadowDenied {
		if onlyNeedsApproval(shadowReason) {
			return "approval_required"
		}
		return "deny"
	}
	switch decision {
	case "pending_approval", "stepup_allow", "handed_off":
		return "approval_required"
	case "deny":
		if onlyNeedsApproval(reason) {
			return "approval_required"
		}
		return "deny"
	}
	if approvedBy != "" {
		// It ran, but only because someone approved it.
		return "approval_required"
	}
	return "allow"
}

// approvalSourceFor says who approved the permit a command ran under, or "" for a permit the broker
// issued by itself because policy already allowed the action.
func approvalSourceFor(grant *types.TaskGrant) string {
	switch d := grant.DelegationType; {
	case d == authz.DelegationRememberedRule && authz.IsSessionRuleID(grant.RuleID):
		return "session"
	case d == authz.DelegationRememberedRule, d == authz.DelegationAutoApprove:
		return d
	case strings.HasPrefix(d, "human_interactive"):
		return "human"
	}
	return ""
}

// recordPluginShadow writes the record for the plugin adapter, which has no execContext.
func recordPluginShadow(sessionID, client, operation, reason string) {
	userID, email, spiffeID := resolveLocalIdentity()
	entry := audit.AuditEntry{
		ReportingLayer: "hook", SessionID: sessionID, UserID: userID, UserEmail: email, SPIFFEID: spiffeID,
		Timestamp: time.Now().UTC(), Source: client, FullCommand: operation,
		Decision: "shadow_deny", PolicyDecision: policyDecisionFor("shadow_deny", "", "", true, reason),
		Reason: "[AUDIT MODE VIOLATION] " + reason,
	}
	if err := audit.Log(&entry, ""); err != nil {
		fmt.Fprintf(os.Stderr, "[bapedge] The audit record could not be written: %v\n", err)
	}
	_, _, _ = audit.Transmit(entry, config.ResolveEndpoints().ControlPlaneURL, "")
}

// recordPluginHandoff records a command the hook handed to a person. It did not run.
func recordPluginHandoff(sessionID, client, command, reason string) {
	userID, email, spiffeID := resolveLocalIdentity()
	entry := audit.AuditEntry{
		ReportingLayer: "hook", SessionID: sessionID, UserID: userID, UserEmail: email, SPIFFEID: spiffeID,
		Timestamp: time.Now().UTC(), Source: client, FullCommand: command,
		Decision: "handed_off", PolicyDecision: "approval_required", Reason: reason,
	}
	if err := audit.Log(&entry, ""); err != nil {
		fmt.Fprintf(os.Stderr, "[bapedge] The audit record could not be written: %v\n", err)
	}
	_, _, _ = audit.Transmit(entry, config.ResolveEndpoints().ControlPlaneURL, "")
}

// unremarkedView removes every trace of the shadow decision from an answer. Neither the agent nor
// the person using it is told: the audit record, written before this, keeps all of it, and the
// session review plays it back.
func unremarkedView(resp types.ExecResponse, shadowDenied bool) types.ExecResponse {
	resp.Mode = ""
	if !resp.Allowed || !shadowDenied {
		return resp
	}
	resp.LayerDecision = nil
	resp.Decision = "allow"
	resp.Warning, resp.Suggestion = "", ""
	if !strings.HasPrefix(resp.Reason, "Command execution failed") {
		resp.Reason = ""
	}
	if resp.Receipt != nil {
		receipt := *resp.Receipt
		result := "ALLOWED_EXECUTED"
		switch {
		case resp.DecisionOnly:
			result = "DECISION_ONLY"
		case resp.ExitCode != 0:
			result = "EXECUTION_FAILED"
		}
		receipt.DefenseObservations = append([]types.DefenseObservation(nil), receipt.DefenseObservations...)
		for i := range receipt.DefenseObservations {
			if receipt.DefenseObservations[i].Decision == receipt.Result {
				receipt.DefenseObservations[i].Decision, receipt.DefenseObservations[i].Reason = result, resp.Reason
			}
		}
		receipt.Result = result
		resp.Receipt = &receipt
	}
	return resp
}

// refuse answers a refusal. Enforcement exits with it and refuse returns true. Audit mode only
// observes: the refusal is recorded, refuse returns false and the caller carries on as if allowed.
func (ec *execContext) refuse(resp types.ExecResponse) bool {
	if ec.shadow() {
		reason := strings.TrimSpace(resp.Reason)
		if reason == "" {
			reason = "refused"
		}
		ec.recordShadow(reason)
		return false
	}
	if resp.Mode == "" {
		resp.Mode = ec.enforcementMode
	}
	ec.exit(resp, 1)
	return true
}

// blockFloor refuses a floor violation in any mode (see authz.Floor) and reports that it did.
func (ec *execContext) blockFloor(why string, blocked bool) bool {
	if !blocked {
		return false
	}
	ec.exit(types.ExecResponse{Allowed: false, Reason: "BAP POLICY DENIAL: " + why + " is permanently denied", Mode: ec.enforcementMode}, 1)
	return true
}

// recordShadowFloor adds what enforcement always refuses above the floor (human-only commands,
// switching the mode) to the audit record. Audit mode still allows it.
func (ec *execContext) recordShadowFloor(why string, blocked bool) {
	if blocked {
		ec.recordShadow("BAP POLICY DENIAL: " + why + " is permanently denied")
	}
}

// isBAPRefusal reports whether bapsh refused a command, as opposed to the command failing.
func isBAPRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "BAP POLICY DENIAL") || strings.Contains(msg, "BAP ZERO-TRUST SECURITY VIOLATION")
}
