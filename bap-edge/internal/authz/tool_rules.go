package authz

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"bap-edge/pkg/types"
)

// A tool rule is a session rule for one tool named in full, with any arguments. It is for tools that
// have no command and no file to judge them by, mostly connector (MCP) tools.

var errNoToolRule = errors.New("no session rule covers this tool")

// shellToolNames are never approved by name: what a shell does is judged command by command.
var shellToolNames = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "powershell": true, "pwsh": true, "cmd": true, "cmd.exe": true,
	"shell": true, "terminal": true, "bapsh": true, "run_command": true, "run_in_terminal": true,
	"run_shell_command": true, "exec_command": true, "shell_command": true, "execute_command": true,
	"apply_patch": true,
}

// IsConnectorTool reports a name of the form mcp__<server>__<tool>.
func IsConnectorTool(name string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(name)), "mcp__")
	if !ok {
		return false
	}
	server, tool, found := strings.Cut(rest, "__")
	return found && server != "" && tool != ""
}

// fileToolNames read or change files, so they are judged by the file, never approved by name.
var fileToolNames = map[string]bool{
	"read": true, "view": true, "view_file": true, "grep": true, "grep_search": true, "glob": true,
	"find_by_name": true, "ls": true, "list_dir": true, "listdirectory": true,
	"write": true, "edit": true, "multiedit": true, "multi_edit": true, "notebookedit": true, "create": true,
	"delete": true, "str_replace": true, "str_replace_editor": true, "str_replace_based_edit_tool": true,
	"replace_file_content": true, "write_to_file": true,
}

// shellLike matches the names the standalone hook treats as shells. A connector is judged by its full
// name whatever its last part is called.
func shellLike(name string) bool {
	return !IsConnectorTool(name) && (shellToolNames[name] || name == "command" || name == "execute" ||
		strings.Contains(name, "shell") || strings.Contains(name, "terminal") || strings.Contains(name, "command") ||
		strings.HasPrefix(name, "exec") || strings.HasPrefix(name, "run_"))
}

// approvableTool reports whether a developer may approve this tool by name. A wildcard character is
// refused because the name becomes an action that policy patterns are matched against.
func approvableTool(name string) bool {
	return name != "" && !strings.ContainsAny(name, "*?[\\ \t\r\n") && !fileToolNames[name] &&
		!targetlessGrantableTools[name] && !webFetchTools[name] && !shellLike(name)
}

// JudgedByName reports a tool that has no file or command to be judged by, so its arguments are only
// scanned for credential paths.
func JudgedByName(tool string) bool {
	name := strings.ToLower(strings.TrimSpace(tool))
	return approvableTool(name) && !harnessOnlyTools[name]
}

// SessionApprovableTool returns the tool a session approval of this request would cover.
func SessionApprovableTool(p PendingApproval) (string, bool) {
	if p.Command != "" || len(p.Actions) != 1 {
		return "", false
	}
	tool, ok := strings.CutPrefix(p.Actions[0], "tool:")
	// The goal is the bare tool name only for a call with no target, the only calls a tool rule covers.
	return tool, ok && approvableTool(tool) && strings.EqualFold(strings.TrimSpace(p.Goal), tool)
}

// matchToolRule returns the live rule under which this session may call the tool behind action, or nil.
func matchToolRule(zspDir, sessionID, action, workspace string) *RememberedRule {
	if sessionID == "" || workspace == "" {
		return nil
	}
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return nil
	}
	ws := canonicalBatchWorkspace(workspace)
	for _, r := range rules {
		if r.Session != sessionID || !IsSessionRuleID(r.ID) || r.Command != "" || r.Workspace != ws ||
			len(r.Actions) != 1 || r.Actions[0] != action ||
			!time.Now().Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.CreatedAt) > MaxSessionRuleTTL || !ruleApproved(r) {
			continue
		}
		rule := r
		return &rule
	}
	return nil
}

// mintToolPermit issues one single-use permit for a tool call that policy allows, or that the
// developer approved for this session. errNoToolRule means neither is true.
func mintToolPermit(zspDir, sessionID, clientType, action, command, workspace string) error {
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return err
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return err
	}
	actions, resources := []string{action}, []string{"workspace://current"}
	decision := policy.Evaluate(actions, resources)
	if len(decision.Denied) > 0 {
		return ErrActionDenied
	}
	by, delegation := "", "policy_automatic_native"
	var binding *types.TaskGrant
	if len(decision.NeedsApproval) > 0 {
		rule := matchToolRule(zspDir, sessionID, action, workspace)
		if rule == nil || effectsRememberable(policy, actions, resources) != nil {
			return errNoToolRule
		}
		by, delegation = rule.CreatedBy, DelegationRememberedRule
		binding = &types.TaskGrant{CommandHash: batchCommandHash(command), WorkspaceRoot: canonicalBatchWorkspace(workspace),
			PolicyHash: batchPolicyHash(policy), Shell: batchShell(nil), RuleID: rule.ID}
	}
	_, _, err = submitTaskEnvelopeBound(zspDir, sessionID, clientType, "TASK_EXECUTION", "Tool call "+action, command,
		actions, resources, by, delegation, 1, 30*time.Second, binding)
	return err
}

// verifyToolCall spends a permit for a tool call with no target, minting one first when allowed to.
// The lock keeps a parallel call of the same tool from spending the permit this one just minted.
func verifyToolCall(zspDir, sessionID, clientType, action, resource, command, workspace string, escapes bool) (svid *types.CryptographicAgentSVID, grant *types.TaskGrant, proof *types.AuditLineageProof, err error) {
	spend := func() {
		svid, grant, proof, err = VerifyOrConsumeSessionZSP(zspDir, sessionID, clientType, action, resource, command, workspace, escapes, true, nil)
	}
	lockErr := withZSPStoreLock(zspDir, "tool-"+batchCommandHash(sessionID+"\x00"+action), func() error {
		if spend(); err == nil {
			return nil
		}
		switch mintErr := mintToolPermit(zspDir, sessionID, clientType, action, command, workspace); {
		case errors.Is(mintErr, errNoToolRule):
		case mintErr != nil:
			err = fmt.Errorf("%w: %w", err, mintErr)
		default:
			spend()
		}
		return nil
	})
	if lockErr != nil {
		return nil, nil, nil, lockErr
	}
	return svid, grant, proof, err
}

// ForgetSessionRules removes every approval a session holds and reports how many.
func ForgetSessionRules(zspDir, sessionID string) (int, error) {
	if sessionID == "" {
		return 0, nil
	}
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if r.Session == sessionID {
			if err := ForgetRememberedRule(zspDir, r.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// toolEffectsApprovable refuses a session rule that policy would never honour.
func toolEffectsApprovable(zspDir string, p PendingApproval) error {
	if p.Workspace == "" {
		return fmt.Errorf("%w for a session: the request names no workspace", ErrNotRememberable)
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, p.SessionID, p.ClientType)
	if err != nil {
		return err
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return err
	}
	return effectsRememberable(policy, p.Actions, p.Resources)
}
