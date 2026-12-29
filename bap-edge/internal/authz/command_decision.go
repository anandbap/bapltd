package authz

import "bap-layers"

// commandDecisions decides every check the broker makes for a command. The actions and resources
// are resolved the way authorization resolves them: a raw file:// resource is outside every
// workspace rule and would look unmatched.
func commandDecisions(policy *PermissionPolicy, command, executable, args, workspace, sessionID, shell string) []PairDecision {
	return checkDecisions(policy, ResolveZSPCommandChecks(command, executable, args, "", "", workspace, shell), workspace, sessionID)
}

func checkDecisions(policy *PermissionPolicy, checks []ZSPActionCheck, workspace, sessionID string) []PairDecision {
	var out []PairDecision
	for _, c := range checks {
		resource := resolveZSPCheckResource(c, workspace, sessionID)
		out = append(out, policy.Evaluate([]string{c.Action}, []string{resource}).Decisions...)
	}
	return out
}

// CommandLayerDecision is the strictest decision the layers give any of a command's checks. The level
// is Unset when there is nothing to check.
func CommandLayerDecision(policy *PermissionPolicy, command, executable, args, workspace, sessionID, shell string) layers.Decision {
	return strictestLayer(commandDecisions(policy, command, executable, args, workspace, sessionID, shell))
}

// NativeToolLayerDecision is CommandLayerDecision for a tool call that is not a shell command.
func NativeToolLayerDecision(policy *PermissionPolicy, tool, target, workspace, sessionID string) layers.Decision {
	return strictestLayer(checkDecisions(policy, ResolveZSPCommandChecks("", "", "", tool, target, workspace), workspace, sessionID))
}

func strictestLayer(decisions []PairDecision) layers.Decision {
	var strictest layers.Decision // Unset: below every level a decision has
	for _, d := range decisions {
		if d.Layer.Level > strictest.Level {
			strictest = d.Layer
		}
	}
	return strictest
}
