package policy

import (
	"errors"
	"fmt"
	"time"
)

// Who may approve a write from a degraded session (ADR-011). The setting covers the whole
// organization and stays on the control plane: it is not part of the bundle sent to clients.
const (
	// ApproverOtherPerson requires someone other than the requester. It is the default.
	ApproverOtherPerson = "other_person"
	// ApproverRequesterAfterSignIn also lets the requester approve, after signing in again.
	ApproverRequesterAfterSignIn = "requester_after_sign_in"
)

const (
	DefaultSignInMaxAge = 5 * time.Minute
	MinSignInMaxAge     = time.Minute
	MaxSignInMaxAge     = time.Hour
)

// ErrWriteApprovalSetting marks a value that is not accepted.
var ErrWriteApprovalSetting = errors.New("invalid write approval setting")

// WriteApprovalSettings says who may approve and how recent the approver's sign-in must be.
type WriteApprovalSettings struct {
	Approver            string `json:"approver"`
	SignInMaxAgeSeconds int    `json:"sign_in_max_age_seconds"`
	Enforce             bool   `json:"enforce,omitempty"`
}

func validApprover(approver string) bool {
	return approver == ApproverOtherPerson || approver == ApproverRequesterAfterSignIn
}

func validSignInAge(seconds int) bool {
	return seconds >= int(MinSignInMaxAge/time.Second) && seconds <= int(MaxSignInMaxAge/time.Second)
}

// effectiveWriteApproval fills in the defaults. A stored value that is not accepted counts as the
// default, which is the strict one.
func effectiveWriteApproval(stored *WriteApprovalSettings) WriteApprovalSettings {
	out := WriteApprovalSettings{Approver: ApproverOtherPerson, SignInMaxAgeSeconds: int(DefaultSignInMaxAge / time.Second)}
	if stored == nil {
		return out
	}
	if validApprover(stored.Approver) {
		out.Approver = stored.Approver
	}
	if validSignInAge(stored.SignInMaxAgeSeconds) {
		out.SignInMaxAgeSeconds = stored.SignInMaxAgeSeconds
	}
	out.Enforce = stored.Enforce
	return out
}

// WriteApproval returns the setting in effect.
func (s *Store) WriteApproval() WriteApprovalSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return effectiveWriteApproval(s.writeApproval)
}

// SetWriteApproval changes the values that are given and returns the setting before and after.
// Nothing changes if a value is not accepted or the change cannot be saved.
func (s *Store) SetWriteApproval(approver *string, signInMaxAgeSeconds *int, enforce ...bool) (before, after WriteApprovalSettings, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before = effectiveWriteApproval(s.writeApproval)
	after = before
	if approver == nil && signInMaxAgeSeconds == nil && len(enforce) == 0 {
		return before, before, fmt.Errorf("%w: approver, sign_in_max_age_seconds, or enforce is required", ErrWriteApprovalSetting)
	}
	if approver != nil {
		if !validApprover(*approver) {
			return before, before, fmt.Errorf("%w: approver must be %s or %s", ErrWriteApprovalSetting, ApproverOtherPerson, ApproverRequesterAfterSignIn)
		}
		after.Approver = *approver
	}
	if signInMaxAgeSeconds != nil {
		if !validSignInAge(*signInMaxAgeSeconds) {
			return before, before, fmt.Errorf("%w: sign_in_max_age_seconds must be from %d to %d", ErrWriteApprovalSetting,
				int(MinSignInMaxAge/time.Second), int(MaxSignInMaxAge/time.Second))
		}
		after.SignInMaxAgeSeconds = *signInMaxAgeSeconds
	}
	if len(enforce) > 0 {
		after.Enforce = enforce[0]
	}
	previous := s.writeApproval
	stored := after
	s.writeApproval = &stored
	if err := s.saveSettingsLocked(); err != nil {
		s.writeApproval = previous
		return before, before, err
	}
	return before, after, nil
}
