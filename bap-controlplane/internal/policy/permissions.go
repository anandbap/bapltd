package policy

import (
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
)

var ErrPermissionSetting = errors.New("invalid permission setting")

// normalizePermissionTiers keeps only denied commands.
func normalizePermissionTiers(in map[string]string) map[string]string {
	var out map[string]string
	for id, tier := range in {
		if !validDeniedCommandID(id) || !strings.EqualFold(strings.TrimSpace(tier), "deny") {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[id] = "deny"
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

// PermissionTiers returns the commands denied on every workstation.
func (s *Store) PermissionTiers() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return maps.Clone(s.bundle.PermissionTiers)
}

// SetPermissionTier denies a command ("cmd.<program>") on every workstation, or with "allow" lifts
// that, and advances the policy version.
func (s *Store) SetPermissionTier(id, tier string) error {
	id = strings.TrimSpace(id)
	tier = strings.ToLower(strings.TrimSpace(tier))
	if !validDeniedCommandID(id) {
		return fmt.Errorf("%w: %q is not a command; levels are set in the Realm and Enclave layers", ErrPermissionSetting, id)
	}
	if tier != "deny" && tier != "allow" {
		return fmt.Errorf("%w: a command is either denied or not (deny or allow)", ErrPermissionSetting)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := maps.Clone(s.bundle.PermissionTiers)
	if next == nil {
		next = map[string]string{}
	}
	next[id] = tier
	s.bundle.PermissionTiers = normalizePermissionTiers(next)
	s.bumpLocked()
	return s.saveSettingsLocked()
}
