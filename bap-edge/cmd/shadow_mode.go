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

// recordPluginShadow writes the record for the plugin adapter, which has no execContext.
func recordPluginShadow(sessionID, client, operation, reason string) {
	userID, email, spiffeID := resolveLocalIdentity()
	entry := audit.AuditEntry{
		ReportingLayer: "hook", SessionID: sessionID, UserID: userID, UserEmail: email, SPIFFEID: spiffeID,
		Timestamp: time.Now().UTC(), Source: client, FullCommand: operation,
		Decision: "shadow_deny", Reason: "[AUDIT MODE VIOLATION] " + reason,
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

// deniedByFloor reads like any other permanent denial, whatever the mode.
func deniedByFloor(why string) types.ExecResponse {
	return types.ExecResponse{
		Allowed:    false,
		Reason:     "BAP POLICY DENIAL: " + why + " is permanently denied",
		Suggestion: "AGENT: do not retry or work around this.",
	}
}

// isBAPRefusal reports whether bapsh refused a command, as opposed to the command failing.
func isBAPRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "BAP POLICY DENIAL") || strings.Contains(msg, "BAP ZERO-TRUST SECURITY VIOLATION")
}
