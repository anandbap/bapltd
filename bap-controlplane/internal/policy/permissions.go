package policy

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Permission toggles: administrator-owned tiers for named groups of rules, delivered to every
// workstation in the signed policy bundle. The edge knows which rules each group controls; the control
// plane owns the catalog (labels, defaults, presets) so the CLI and the v3 UI show the same switches.
//
// Credential, secret, policy and governance rules are deliberately not toggles.

// PermissionToggle describes one switch.
type PermissionToggle struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Default     string   `json:"default"`
	Risk        string   `json:"risk"`    // low | medium | high: how much an "allow" opens
	Actions     []string `json:"actions"` // canonical action patterns the toggle governs (matches the edge rules)
}

// PermissionPreset is a named combination of toggles.
type PermissionPreset struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	Description string            `json:"description"`
	Tiers       map[string]string `json:"tiers"` // toggle id -> tier; toggles not listed take their default
}

var ErrPermissionSetting = errors.New("invalid permission setting")

var permissionCatalog = []PermissionToggle{
	{"git-local", "Local git", "checkout, switch, merge, rebase, commit, stash, cherry-pick, revert, restore, worktree: nothing leaves the machine", "allow", "low", []string{"git:commit:write", "git:branch:write", "git:reset:soft", "git:cherry-pick:write", "git:revert:write", "git:restore:write", "git:worktree:write", "git:mv:write", "git:apply:write", "git:am:write", "git:bisect:write", "git:notes:write"}},
	{"git-sync", "git fetch / pull", "fetch and pull from a configured remote (a URL or path is always approved)", "allow", "low", []string{"git:pull:read"}},
	{"git-rewrite", "Discard local work", "git reset --hard, clean, rm, branch -D, restore, checkout of files, checkout or switch --force", "approve", "medium", []string{"git:reset:hard", "git:clean:force", "git:rm:write", "git:branch:delete", "git:changes:discard"}},
	{"git-push", "git push and remotes", "git push, changing remotes, editing git config (aliases, hooks)", "approve", "high", []string{"git:push", "git:push:*", "git:remote:write", "git:config:write"}},
	{"workspace-edit", "Edit workspace files", "create and modify files inside the workspace", "allow", "low", []string{"fs:write", "fs:file:write", "fs:file:edit", "workspace:mutate", "repo:write"}},
	{"build-test", "Build and test", "go, cargo, mvn, gradle, npm test and similar inside the workspace", "allow", "low", []string{"dev:go:test", "dev:go:build", "dev:go:vet", "dev:go:fmt", "dev:go:mod", "dev:cargo:check", "dev:cargo:test", "dev:cargo:build", "dev:mvn:test", "dev:gradle:test", "dev:test:exec", "dev:package:test"}},
	{"interpreters", "Interpreters and unknown programs", "bash, python, node and unclassified binaries: they can do anything", "approve", "high", []string{"cli:*:exec", "dev:python:exec", "dev:go:run", "dev:node:*", "dev:package:install", "dev:package:run", "dev:package:exec", "exec:opaque", "exec:unknown"}},
	{"network-egress", "Network access", "http and other outbound network calls", "approve", "high", []string{"http:*", "net:*", "network:egress"}},
}

var permissionPresets = []PermissionPreset{
	{"balanced", "Balanced (default)", "Everyday git, edit and build are free; publishing, interpreters and network need approval", map[string]string{}},
	{"developer", "Developer", "Also lets interpreters run and discarding local work; publishing and network still need approval",
		map[string]string{"interpreters": "allow", "git-rewrite": "allow"}},
	{"push-only", "Protect git push only", "Everything is free except git push (and remotes/config); credentials and policy files stay locked",
		map[string]string{"interpreters": "allow", "git-rewrite": "allow", "network-egress": "allow"}},
	{"strict", "Strict", "Every git change, not just publishing, needs approval",
		map[string]string{"git-local": "approve", "git-sync": "approve"}},
}

// PermissionCatalog returns the toggles and presets in display order.
func PermissionCatalog() ([]PermissionToggle, []PermissionPreset) {
	return append([]PermissionToggle(nil), permissionCatalog...), append([]PermissionPreset(nil), permissionPresets...)
}

func toggleDefault(id string) (string, bool) {
	if validDeniedCommandID(id) {
		return "allow", true // not on the deny list: BAP adds no rule of its own
	}
	for _, t := range permissionCatalog {
		if t.ID == id {
			return t.Default, true
		}
	}
	return "", false
}

// ValidPermissionTier reports whether tier is allow, approve or deny.
func ValidPermissionTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "allow", "approve", "deny":
		return true
	}
	return false
}

// normalizePermissionTiers keeps only known toggles set to a non-default tier, so an untouched fleet
// signs exactly the bytes it signed before this feature existed.
func normalizePermissionTiers(in map[string]string) map[string]string {
	var out map[string]string
	for id, tier := range in {
		def, ok := toggleDefault(id)
		t := strings.ToLower(strings.TrimSpace(tier))
		if !ok || !ValidPermissionTier(t) || t == def {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[id] = t
	}
	return out
}

// EncodePermissionTiers is the canonical, signed form: sorted "id:tier" pairs joined by commas.
func EncodePermissionTiers(tiers map[string]string) string {
	if len(tiers) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tiers))
	for id, t := range tiers {
		parts = append(parts, id+":"+t)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func copyTiers(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// PermissionTiers returns the toggles currently set away from their default.
func (s *Store) PermissionTiers() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return copyTiers(s.bundle.PermissionTiers)
}

// EffectivePermissionTiers returns every toggle with its effective tier (default or set).
func (s *Store) EffectivePermissionTiers() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]string{}
	for _, t := range permissionCatalog {
		out[t.ID] = t.Default
		if v, ok := s.bundle.PermissionTiers[t.ID]; ok {
			out[t.ID] = v
		}
	}
	return out
}

// SetPermissionTier sets one toggle for the whole fleet and advances the policy version.
func (s *Store) SetPermissionTier(id, tier string) error {
	id = strings.TrimSpace(id)
	tier = strings.ToLower(strings.TrimSpace(tier))
	if _, ok := toggleDefault(id); !ok {
		return fmt.Errorf("%w: unknown toggle %q", ErrPermissionSetting, id)
	}
	if !ValidPermissionTier(tier) {
		return fmt.Errorf("%w: tier must be allow, approve or deny", ErrPermissionSetting)
	}
	if validDeniedCommandID(id) && tier == "approve" {
		return fmt.Errorf("%w: a command is either denied or not (deny or allow)", ErrPermissionSetting)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := copyTiers(s.bundle.PermissionTiers)
	if next == nil {
		next = map[string]string{}
	}
	next[id] = tier
	s.bundle.PermissionTiers = normalizePermissionTiers(next)
	s.bumpLocked()
	return s.saveSettingsLocked()
}

// SetPermissionPreset replaces all toggles with a preset's tiers.
func (s *Store) SetPermissionPreset(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range permissionPresets {
		if p.ID == name {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.bundle.PermissionTiers = normalizePermissionTiers(withDeniedCommands(p.Tiers, s.bundle.PermissionTiers))
			s.bumpLocked()
			return s.saveSettingsLocked()
		}
	}
	return fmt.Errorf("%w: unknown preset %q", ErrPermissionSetting, name)
}

// ResetPermissionTiers returns every toggle to its default. The command deny list stays.
func (s *Store) ResetPermissionTiers() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle.PermissionTiers = withDeniedCommands(nil, s.bundle.PermissionTiers)
	s.bumpLocked()
	return s.saveSettingsLocked()
}
