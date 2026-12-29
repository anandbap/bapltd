package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Company sensitive paths: files an administrator wants a person to approve before an agent changes
// them, delivered in the signed bundle. See docs/superpowers/specs/2026-12-28-sensitive-paths-design.md.

var ErrSensitivePath = errors.New("invalid sensitive path")

const maxSensitivePaths = 50

// EncodeSensitivePaths is the canonical, signed form: a sorted JSON array. Keep in sync with
// bap-edge/internal/policystore.
func EncodeSensitivePaths(list []string) string {
	if len(list) == 0 {
		return ""
	}
	sorted := slices.Clone(list)
	slices.Sort(sorted)
	data, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	return string(data)
}

// cleanSensitivePath accepts a workspace-relative file, or a folder ending "/".
func cleanSensitivePath(p string) (string, error) {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	bad := p == "" || len(p) > 256 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "*?[:")
	for _, part := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		bad = bad || part == "" || part == "." || part == ".."
	}
	if bad {
		return "", fmt.Errorf("%w: give a file or a folder ending in /, relative to the project, without wildcards or ..", ErrSensitivePath)
	}
	return p, nil
}

// AddSensitivePath lists one more path and advances the policy version.
func (s *Store) AddSensitivePath(p string) error {
	p, err := cleanSensitivePath(p)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.bundle.SensitivePaths
	if len(old) >= maxSensitivePaths {
		return fmt.Errorf("%w: at most %d entries", ErrSensitivePath, maxSensitivePaths)
	}
	if slices.ContainsFunc(old, func(have string) bool { return strings.EqualFold(have, p) }) {
		return fmt.Errorf("%w: %q is already listed", ErrSensitivePath, p)
	}
	next := append(slices.Clone(old), p)
	slices.Sort(next)
	s.bundle.SensitivePaths = next
	s.bumpLocked()
	return s.saveSettingsLocked()
}

// RemoveSensitivePath unlists one path. The built-in CI files stay sensitive.
func (s *Store) RemoveSensitivePath(p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(s.bundle.SensitivePaths), func(have string) bool { return have == p })
	if len(next) == len(s.bundle.SensitivePaths) {
		return fmt.Errorf("%w: %q is not listed", ErrSensitivePath, p)
	}
	if len(next) == 0 {
		next = nil
	}
	s.bundle.SensitivePaths = next
	s.bumpLocked()
	return s.saveSettingsLocked()
}
