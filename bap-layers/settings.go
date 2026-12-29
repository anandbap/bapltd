package layers

import (
	"errors"
	"slices"
	"time"
)

// proven reports whether every layer in the stack is present, signed and in date.
func (st Stack) proven(now time.Time) bool {
	for _, s := range st.Chain {
		if s.Problem != "" || s.Layer == nil || !s.Layer.ExpiresAt.After(now) {
			return false
		}
	}
	return len(st.Chain) > 0
}

// SensitivePaths are the files every level wants a person to approve before an agent changes them.
// A level can add to them and never remove another's. An error means they are unknown.
func (st Stack) SensitivePaths(now time.Time) ([]string, error) {
	if !st.proven(now) {
		return nil, errors.New("the policy layers are missing, unsigned or expired")
	}
	var paths []string
	for _, s := range st.Chain {
		paths = append(paths, s.Layer.SensitivePaths...)
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

// PromptCapture is the Realm's prompt capture mode, or "" when it sets none or cannot be trusted.
func (st Stack) PromptCapture(now time.Time) string {
	if !st.proven(now) {
		return ""
	}
	return st.Chain[0].Layer.PromptCapture
}
