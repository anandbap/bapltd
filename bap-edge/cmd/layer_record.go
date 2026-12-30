package cmd

import (
	"strings"

	"bap-edge/internal/authz"
	"bap-layers"
)

// layerRecordFor returns what the audit record says the layers decided. It is nil when that does not
// match what policy wanted, because then something outside the layers decided.
func layerRecordFor(policyDecision string, d layers.Decision) *layers.Record {
	wanted := "deny"
	switch d.Level {
	case layers.Allow:
		wanted = "allow"
	case layers.Typed, layers.Passkey:
		wanted = "approval_required"
	}
	if wanted != policyDecision {
		return nil
	}
	r := d.Record()
	return &r
}

// setNativeTool says the request is a tool call rather than a shell command.
func (ec *execContext) setNativeTool(tool, target string) {
	ec.nativeTool, ec.nativeTarget = tool, target
	ec.fullCommand = "tool:" + tool + " " + target
	ec.executable = strings.ToLower(tool)
	ec.cmdArguments = target
}

// commandLayerDecision is what the audit record of this command says the layers decided.
func (ec *execContext) commandLayerDecision(policyDecision string) *layers.Record {
	policy, err := authz.DefaultPermissionPolicy()
	if err != nil {
		return nil
	}
	var d layers.Decision
	if ec.nativeTool != "" {
		// Its record says "tool:Read x", which must not be judged as a shell command.
		d = authz.NativeToolLayerDecision(policy, ec.nativeTool, ec.nativeTarget, authz.GetWorkspaceRoot(), ec.sessionID)
	} else {
		d = authz.CommandLayerDecision(policy, ec.fullCommand, ec.executable, ec.cmdArguments, authz.GetWorkspaceRoot(), ec.sessionID, ec.shell)
	}
	if d.Level == layers.Unset {
		return nil
	}
	return layerRecordFor(policyDecision, d)
}
