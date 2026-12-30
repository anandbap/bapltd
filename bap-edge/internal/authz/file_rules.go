package authz

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"bap-edge/pkg/types"
)

// A file rule is a session rule for edits to one sensitive file. It never covers a shell command.

// DelegationFileRule marks a permit minted from a file rule.
const DelegationFileRule = "session_file_rule"

var errNoFileRule = errors.New("no session rule covers this file")

// SessionApprovableFile returns the file a session approval of this request would cover.
func SessionApprovableFile(p PendingApproval) (string, bool) {
	if p.Command != "" || len(p.Actions) != 1 || p.Actions[0] != SensitiveWriteAction ||
		len(p.Resources) != 1 || !strings.HasPrefix(p.Resources[0], repoFileScheme) {
		return "", false
	}
	return strings.TrimPrefix(p.Resources[0], repoFileScheme), true
}

// fileEffectsApprovable is effectsRememberable without the NoAutoApprove refusal: a person is
// approving this one file by name, which is the point of the rule.
func fileEffectsApprovable(zspDir string, p PendingApproval) error {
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
	if hits := FindHighRiskEscalationActions(p.Actions); len(hits) > 0 {
		return fmt.Errorf("%w: %v changes policy or privileges", ErrNotRememberable, hits)
	}
	if !policy.InBoundary(p.Resources[0]) {
		return fmt.Errorf("%w: %s is outside the workspace", ErrNotRememberable, p.Resources[0])
	}
	if ev := policy.Evaluate(p.Actions, p.Resources); len(ev.Denied) > 0 {
		return fmt.Errorf("%w: policy denies %s", ErrNotRememberable, FormatPairs(ev.Denied))
	}
	return nil
}

func matchFileRule(zspDir, sessionID, resource, workspace string) *RememberedRule {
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
			len(r.Actions) != 1 || r.Actions[0] != SensitiveWriteAction ||
			len(r.Resources) != 1 || r.Resources[0] != resource ||
			!time.Now().Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.CreatedAt) > MaxSessionRuleTTL || !ruleApproved(r) {
			continue
		}
		rule := r
		return &rule
	}
	return nil
}

// mintFilePermit issues one single-use permit when the session holds a rule for this file.
func mintFilePermit(zspDir, sessionID, clientType, resource, command, workspace string) error {
	rule := matchFileRule(zspDir, sessionID, resource, workspace)
	if rule == nil {
		return errNoFileRule
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return err
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return err
	}
	binding := &types.TaskGrant{CommandHash: batchCommandHash(command), WorkspaceRoot: canonicalBatchWorkspace(workspace),
		PolicyHash: batchPolicyHash(policy), Shell: batchShell(nil), RuleID: rule.ID}
	_, _, err = submitTaskEnvelopeBound(zspDir, sessionID, clientType, "TASK_EXECUTION", "Edit "+resource, command,
		[]string{SensitiveWriteAction}, []string{resource}, rule.CreatedBy, DelegationFileRule, 1, 30*time.Second, binding)
	return err
}
