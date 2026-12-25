package authz

import (
	"errors"
	"fmt"
	"strings"
)

// ErrHandoff marks a refusal that a person resolves by running the command. It wraps the refusal
// that led to it.
var ErrHandoff = errors.New("BAP HANDOFF: a person runs this")

// HandoffEnabled reads the workstation approval setting. cmd registers it, because config cannot be
// imported here; with nothing registered handoff stays on.
var HandoffEnabled = func() bool { return true }

// HandOverGuidance is what an agent is told at session start while handoff is on. cchook, a separate
// module, carries the same text.
const HandOverGuidance = "For shell commands, handoff is on and replaces approval requests. A person runs: git add, commit, stash and push; deletions; interpreters and unknown programs; installs; network calls. Do not try these. When your reads and edits are done, give one numbered list of exact commands in the person's shell, what each affects and what result to expect. Then check the result with reads or the output they paste."

// handsOver says whether a command with no usable permit goes to a person. Before an automatic
// permit is tried (refused is nil) only approval-tier actions and local git writes do; after the
// refusal, so does anything that would otherwise become an approval request. A denial never does.
func handsOver(zspDir, sessionID, clientType, command, workspace string, checks []ZSPActionCheck, refused error) bool {
	// Using another agent's session is a denial, not work for a person.
	if command == "" || !HandoffEnabled() || errors.Is(refused, ErrSessionNotOwned) {
		return false
	}
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	var policy *PermissionPolicy
	if _, _, _, secret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType); err == nil {
		policy, _ = LoadPermissionPolicy(zspDir, secret)
	}
	if policy == nil {
		policy, _ = DefaultPermissionPolicy()
	}
	if policy == nil {
		return false
	}
	// An effect the administrator approved runs.
	if IsApprovedLocalCommand(command, "", "", workspace) {
		return false
	}
	_, resources, decision := EvaluateApprovalScope(policy, checks, workspace, sessionID)
	if len(decision.Denied) > 0 {
		return false
	}
	if len(decision.NeedsApproval) > 0 {
		return true
	}
	for _, c := range checks {
		if c.Action == "git:commit:write" {
			return true
		}
	}
	return refused != nil && RaisesApprovalRequest(policy, checks, resources, decision, refused)
}

// HandOverError is the refusal an agent reads for a handed-over command.
func HandOverError(command string) error {
	return fmt.Errorf("%w.\n    %s\n"+
		"AGENT: do not retry or request approval. Finish your reads and edits, then give the developer the exact commands in order, "+
		"what each affects and what result to expect. If nobody is there to run them, stop and say so.", ErrHandoff, strings.TrimSpace(command))
}

// HandOverNotice is HandOverError's text.
func HandOverNotice(command string) string { return HandOverError(command).Error() }
