package authz

import "bap-layers"

// commandDecisions decides every check the broker makes for a command. The actions and resources
// are resolved the way authorization resolves them: a raw file:// resource is outside every
// workspace rule and would look unmatched.
func commandDecisions(policy *PermissionPolicy, command, executable, args, workspace, sessionID, shell string) []PairDecision {
	var out []PairDecision
	for _, c := range ResolveZSPCommandChecks(command, executable, args, "", "", workspace, shell) {
		resource := resolveZSPCheckResource(c, workspace, sessionID)
		out = append(out, policy.Evaluate([]string{c.Action}, []string{resource}).Decisions...)
	}
	return out
}

// CommandLayerDecision is the strictest decision the layers give any of a command's checks. The level
// is Unset when there is nothing to check.
func CommandLayerDecision(policy *PermissionPolicy, command, executable, args, workspace, sessionID, shell string) layers.Decision {
	var strictest layers.Decision // Unset: below every level a decision has
	for _, d := range commandDecisions(policy, command, executable, args, workspace, sessionID, shell) {
		if d.Layer.Level > strictest.Level {
			strictest = d.Layer
		}
	}
	return strictest
}
