package authz

import (
	"sort"
	"strings"
)

// Control-plane permission toggles.
//
// An administrator changes the tier of a named group of rules from the control plane (CLI or v3 UI).
// The change travels in the Ed25519-signed policy bundle as {toggle id -> tier}; this file applies it to
// the policy the engine evaluates. Only the groups listed below can be changed; credential, secret,
// policy and governance rules are not toggles and are never touched, and a toggle can only change the
// tier of the rules it names, so it cannot add a pattern or widen any other rule.

// Toggle IDs. They are part of the signed bundle format: keep them stable.
const (
	ToggleGitLocal      = "git-local"
	ToggleGitSync       = "git-sync"
	ToggleGitRewrite    = "git-rewrite"
	ToggleGitPush       = "git-push"
	ToggleWorkspaceEdit = "workspace-edit"
	ToggleBuildTest     = "build-test"
	ToggleInterpreters  = "interpreters"
	ToggleNetworkEgress = "network-egress"
)

// toggleRules maps each toggle to the rule IDs in the embedded policy whose tier it sets.
var toggleRules = map[string][]string{
	ToggleGitLocal:      {"allow-git-local"},
	ToggleGitSync:       {"allow-git-sync"},
	ToggleGitRewrite:    {"approve-git-rewrite"},
	ToggleGitPush:       {"approve-git-push"},
	ToggleWorkspaceEdit: {"allow-workspace-mutate"},
	ToggleBuildTest:     {"allow-build-and-test"},
	ToggleInterpreters:  {"approve-interpreters-and-unknown-exec"},
	ToggleNetworkEgress: {"approve-network-egress"},
}

// PermissionTierOverrides is installed by the command layer from the verified, cached control-plane
// bundle; nil or an empty map means "shipped defaults".
var PermissionTierOverrides func() map[string]string

// PermissionToggleIDs lists the toggle IDs this build understands, sorted.
func PermissionToggleIDs() []string {
	ids := make([]string, 0, len(toggleRules))
	for id := range toggleRules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ApplyPermissionToggles returns a copy of p with the toggles applied. Unknown toggle IDs and
// invalid tiers are ignored (a newer control plane may know toggles this build does not), so a bad
// value can never loosen anything by accident. p is not modified.
func ApplyPermissionToggles(p *PermissionPolicy, tiers map[string]string) *PermissionPolicy {
	if p == nil || len(tiers) == 0 {
		return p
	}
	out := *p
	out.Rules = append([]PermissionRule(nil), p.Rules...)
	for id, tier := range tiers {
		ruleIDs, known := toggleRules[id]
		if !known {
			continue
		}
		t := PermissionTier(strings.ToLower(strings.TrimSpace(tier)))
		if t != TierAllow && t != TierApprove && t != TierDeny {
			continue
		}
		for i := range out.Rules {
			for _, rid := range ruleIDs {
				if out.Rules[i].ID == rid {
					out.Rules[i].Tier = t
				}
			}
		}
	}
	return &out
}

func withControlPlaneToggles(p *PermissionPolicy, err error) (*PermissionPolicy, error) {
	if err != nil || p == nil || PermissionTierOverrides == nil {
		return p, err
	}
	return ApplyPermissionToggles(p, PermissionTierOverrides()), nil
}

// PermissionToggleInfo describes one toggle for `bapedge policy show`. The control plane owns the
// catalog it shows administrators; this is the edge's read-only copy so an enrolled machine can
// explain what is in force without asking the control plane anything.
type PermissionToggleInfo struct {
	ID, Default, Risk, Description string
}

// PermissionToggleCatalog lists the toggles in display order with their shipped defaults.
func PermissionToggleCatalog() []PermissionToggleInfo {
	return []PermissionToggleInfo{
		{ToggleGitLocal, "allow", "low", "checkout, switch, merge, rebase, commit, stash, cherry-pick, revert, restore, worktree: nothing leaves the machine"},
		{ToggleGitSync, "allow", "low", "fetch and pull from a configured remote (a URL or path is always approved)"},
		{ToggleGitRewrite, "approve", "medium", "git reset --hard, clean, rm, branch -D"},
		{ToggleGitPush, "approve", "high", "git push, changing remotes, editing git config (aliases, hooks)"},
		{ToggleWorkspaceEdit, "allow", "low", "create and modify files inside the workspace"},
		{ToggleBuildTest, "allow", "low", "go, cargo, mvn, gradle, npm test and similar inside the workspace"},
		{ToggleInterpreters, "approve", "high", "bash, python, node and unclassified binaries: they can do anything"},
		{ToggleNetworkEgress, "approve", "high", "http and other outbound network calls"},
	}
}
