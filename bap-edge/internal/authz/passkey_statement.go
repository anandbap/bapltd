package authz

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
)

// A saved permission (a rule, a window, a trusted folder, an installed policy) keeps the passkey
// record that created it. Its own HMAC is made with a secret on this machine, so in passkey mode it
// is used only while that record verifies and says what the permission says.

// StatementApproved says whether a permission described by statement may be used. In typed-code mode
// it always may.
func StatementApproved(rec *passkey.Record, statement string) bool {
	on, keys := passkeyMode()
	if !on {
		return true
	}
	return rec != nil && rec.Request.Command == statement && passkey.Verify(*rec, keys) == nil
}

// AutoApproveStatement is what a person signs to open an auto-approve window.
func AutoApproveStatement(until time.Time) string {
	return "turn on auto-approve until " + until.UTC().Format(time.RFC3339)
}

// PolicyStatement is what a person signs to install a permission policy.
func PolicyStatement(policy []byte) string {
	return "install the permission policy " + batchCommandHash(string(policy))
}

// PermissionStatement is what a person signs to trust a folder. A session or project permission is
// tied to its workspace.
func PermissionStatement(p PathPermission, scope, workspaceRoot string) string {
	scope = strings.ToLower(scope)
	workspace := ""
	if scope != "global" {
		workspace = " for workspace " + canonicalBatchWorkspace(workspaceRoot)
	}
	actions := slices.Clone(p.Actions)
	slices.Sort(actions)
	return fmt.Sprintf("trust %q (%s, %s)%s until %s", filepath.Clean(p.Path), strings.Join(actions, ","), scope,
		workspace, p.Until.UTC().Format(time.RFC3339))
}

// ruleApproved checks a remembered or session rule against the approval it was made from.
func ruleApproved(r RememberedRule) bool {
	on, keys := passkeyMode()
	if !on {
		return true
	}
	if r.Approval == nil || passkey.Verify(*r.Approval, keys) != nil {
		return false
	}
	a := r.Approval.Request
	scope, maxTTL := "remember", MaxRememberTTL
	if r.Session != "" {
		scope, maxTTL = "session", MaxSessionRuleTTL
	}
	// The rule's own times are not signed, so its end is measured from when the person signed.
	signed, err := time.Parse(time.RFC3339, a.CreatedAt)
	if err != nil || r.ExpiresAt.After(signed.Add(maxTTL+time.Hour)) {
		return false
	}
	if r.Command != "" && r.Session != "" {
		if command, err := SessionScope(a.Command); err != nil || command != r.Scope {
			return false
		}
	}
	return a.Scope == scope && (r.Session == "" || a.Session == r.Session) && strings.TrimSpace(a.Command) == r.Command &&
		canonicalBatchWorkspace(a.Project) == r.Workspace &&
		slices.Equal(uniqueSorted(a.Actions), r.Actions) && slices.Equal(uniqueSorted(a.Resources), r.Resources)
}

// checkRuleGrant passes a permit made from a rule only while an approved rule still covers the use.
func checkRuleGrant(zspDir string, g *types.TaskGrant, checks []ZSPActionCheck, command, workspace string) error {
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.ID != g.RuleID || !time.Now().Before(r.ExpiresAt) || r.Workspace != canonicalBatchWorkspace(workspace) || !ruleApproved(r) ||
			(r.Session != "" && r.Session != g.SessionID && r.Session != g.RequestingSessionID) {
			continue
		}
		switch {
		case r.Command == "": // a tool or file rule names no command
		case r.Scope != "":
			if scope, err := SessionScope(command); err != nil || scope != r.Scope {
				continue
			}
		case strings.TrimSpace(command) != r.Command:
			continue
		}
		return recordCovers(passkey.Request{Actions: r.Actions, Resources: r.Resources}, checks)
	}
	return fmt.Errorf("%w: no approved rule covers this", ErrPasskeyRequired)
}

// checkPasskeyUse is the passkey check for one use of a permit, by how the permit was made.
func checkPasskeyUse(zspDir string, pol *PermissionPolicy, g *types.TaskGrant, checks []ZSPActionCheck, command, workspace, shell string, now time.Time) error {
	if on, _ := passkeyMode(); !on || !needsApprovalNow(pol, checks, command, workspace, shell) {
		return nil
	}
	var actions, resources []string
	for _, c := range checks {
		actions, resources = append(actions, c.Action), append(resources, c.CanonicalResource)
	}
	ev := pol.Evaluate(actions, resources)
	// A window stands in for a person only within what a window may cover.
	windowMayCover := len(ev.Denied) == 0 && len(FindHighRiskEscalationActions(actions)) == 0
	switch g.DelegationType {
	case DelegationOfflineHistory:
		return checkHistoryGrant(zspDir, g, checks, command, workspace, true, now)
	case DelegationRememberedRule, DelegationFileRule:
		return checkRuleGrant(zspDir, g, checks, command, workspace)
	case DelegationAutoApprove:
		never := slices.ContainsFunc(ev.NeedsApproval, func(d PairDecision) bool { return d.NoAutoApprove })
		if windowMayCover && !never && AutoApproveActive != nil && AutoApproveActive() && !offlinePasskey() {
			return nil
		}
	case DelegationDevOverride:
		if windowMayCover && DevOverrideActive != nil && DevOverrideActive() {
			return nil
		}
	}
	return checkGrantApproval(g, checks, command, true, now)
}
