package policy

import (
	"errors"
	"slices"
	"strings"
)

// Trusted places are folders an administrator says only administrators install into. Approved code
// there, which its user cannot change, gets an enterprise identity. Everything else is local.

// ErrTrustedPlace is a folder that cannot be a trusted place.
var ErrTrustedPlace = errors.New("a trusted place is a full folder path below the root, with no . or .. in it")

const maxTrustedPlaces = 64

// placeParts normalizes a path from any operating system: forward slashes, and lower case for a
// Windows path. It returns false for a relative path, a network share, or one with . or .. in it.
func placeParts(path string) (string, bool) {
	p := strings.ReplaceAll(path, `\`, "/")
	windows := len(p) >= 3 && p[1] == ':' && p[2] == '/'
	switch {
	case windows:
		p = strings.ToLower(p)
	case !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//"):
		return "", false
	}
	p = strings.TrimRight(p, "/")
	for i, part := range strings.Split(p, "/") {
		if part == "." || part == ".." || (i > 0 && part == "") {
			return "", false
		}
	}
	return p, true
}

// UnderTrustedPlace reports whether program is a file below one of places.
func UnderTrustedPlace(program string, places []string) bool {
	file, ok := placeParts(program)
	if !ok {
		return false
	}
	for _, place := range places {
		folder, ok := placeParts(place)
		// A root has no slash left after trimming: "" or "c:".
		if ok && strings.Contains(folder, "/") && strings.HasPrefix(file, folder+"/") {
			return true
		}
	}
	return false
}

// TrustedPlaces lists the trusted folders.
func (s *Store) TrustedPlaces() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.trustedPlaces)
}

// SetTrustedPlaces replaces the trusted folders. Empty lines are dropped.
func (s *Store) SetTrustedPlaces(places []string) error {
	next := []string{}
	for _, place := range places {
		if place = strings.TrimSpace(place); place == "" {
			continue
		}
		folder, ok := placeParts(place)
		if !ok || !strings.Contains(folder, "/") || len(place) > 500 {
			return ErrTrustedPlace
		}
		next = append(next, place)
	}
	if len(next) > maxTrustedPlaces {
		return ErrTrustedPlace
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.trustedPlaces
	s.trustedPlaces = next
	if err := s.saveSettingsLocked(); err != nil {
		s.trustedPlaces = old
		return err
	}
	return nil
}
