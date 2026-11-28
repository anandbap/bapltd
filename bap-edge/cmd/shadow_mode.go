package cmd

import (
	"strings"
	"sync"

	"bap-edge/internal/authz"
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

func shadowFloorRefusal(why, mode string) types.ExecResponse {
	return types.ExecResponse{
		Allowed:    false,
		Reason:     "BAP POLICY DENIAL: shadow mode still refuses " + why,
		Suggestion: "AGENT: do not retry or work around this.",
		Mode:       mode,
	}
}

// isBAPRefusal reports whether bapsh refused a command, as opposed to the command failing.
func isBAPRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "BAP POLICY DENIAL") || strings.Contains(msg, "BAP ZERO-TRUST SECURITY VIOLATION")
}
