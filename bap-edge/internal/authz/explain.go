package authz

import (
	"fmt"
	"strings"

	"bap-layers"
)

// PermitVerdict is the answer to "what would BAP do with this command, right now?". It is
// side-effect free: nothing is minted, no session file is written, nothing is consumed.
type PermitVerdict struct {
	// AutoPermit is true when the broker would issue a single-use permit by itself.
	AutoPermit bool `json:"auto_permit"`
	// Outcome is "auto-permit", "needs-approval" or "denied".
	Outcome string `json:"outcome"`
	// Reason says why, in one sentence a developer can act on.
	Reason string `json:"reason"`
	// Rows are the policy decision for each effect the classifier sees.
	Rows []PermitRow `json:"rows"`
}

// PermitRow is one effect of a command and the policy rule that decides it.
type PermitRow struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Tier     string `json:"tier"`
	Rule     string `json:"rule"`
	// Record is what the layers decided for this effect, and what a person can do about it.
	layers.Record
}

// explainDenyList returns why the administrator's deny list refuses command, or "".
func explainDenyList(command string) string {
	pipe, err := ParseAST(command)
	if err != nil || pipe == nil {
		return ""
	}
	var walk func(n *ASTNode) string
	walk = func(n *ASTNode) string {
		for _, sub := range n.SubCommands {
			if reason := walk(sub); reason != "" {
				return reason
			}
		}
		return deniedArgsReason(n.Args, 0)
	}
	for _, node := range pipe.Nodes {
		if reason := walk(node); reason != "" {
			return reason
		}
	}
	return ""
}

// ExplainCommand reports the policy decision for every effect of command and whether the broker
// would turn it into an automatic permit. It uses the same candidate check, the same checks and the
// same policy evaluation as AuthorizeSessionCommandBatch, so the two cannot disagree; the only thing it does not
// see is a permit that already exists, which can only make a command easier, never harder.
func ExplainCommand(policy *PermissionPolicy, command, workspace string, shell ...string) PermitVerdict {
	v := PermitVerdict{Outcome: "needs-approval"}
	if reason := explainDenyList(command); reason != "" {
		v.Outcome, v.Reason = "denied", reason
		return v
	}
	if _, err := ParseAST(command); err != nil {
		v.Reason = "BAP could not parse the command, so it cannot be permitted automatically: " + err.Error()
		return v
	}
	var denied, approve []string
	for _, d := range commandDecisions(policy, command, "", "", workspace, "", strings.Join(shell, "")) {
		record := d.Layer.Record()
		// A rule in code (sensitive files) can be stricter than the level; its reason is then what to do.
		if (d.Tier == TierAllow) != (d.Layer.Level == layers.Allow) || (d.Tier == TierDeny) != (d.Layer.Level == layers.Deny) {
			record.Next = d.Reason
		}
		v.Rows = append(v.Rows, PermitRow{Action: d.Action, Resource: d.Resource, Tier: string(d.Tier), Rule: d.RuleID, Record: record})
		switch d.Tier {
		case TierDeny:
			denied = append(denied, d.Action)
		case TierApprove:
			approve = append(approve, d.Action)
		}
	}
	if len(denied) > 0 {
		v.Outcome = "denied"
		v.Reason = "policy denies " + strings.Join(denied, ", ") + "; no approval can change that"
		return v
	}
	if len(approve) > 0 {
		v.Reason = "policy requires a human to approve " + strings.Join(approve, ", ") + " (`bapedge zsp autoapprove` covers some effects for a bounded window)"
		return v
	}
	if len(v.Rows) == 0 {
		v.Reason = "the classifier found no effects it understands, so a human decides"
		return v
	}
	if _, ok := automaticBatchChecks(command, workspace, shell...); !ok {
		switch {
		case hasUnsafeBatchSyntax(command, batchShell(shell)):
			v.Reason = "policy allows it, but the command uses syntax BAP cannot see through (a backtick, $, a subshell, group or line break outside quotes), so it needs a human"
		default:
			v.Reason = "policy allows it, but it includes something that never rides an automatic permit (an interpreter or script, a publish, delete or network effect, a flag that hides an effect, or an unknown tool), so it needs a human"
		}
		return v
	}
	v.AutoPermit = true
	v.Outcome = "auto-permit"
	v.Reason = fmt.Sprintf("policy allows all %d effect(s) and the command is simple enough to see completely: the broker issues a single-use permit by itself", len(v.Rows))
	return v
}
