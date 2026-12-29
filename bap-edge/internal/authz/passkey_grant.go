package authz

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
)

// In passkey mode a permit for anything the policy holds for a person must carry that person's
// signed approval. The permit's own HMAC is made with a secret on this machine, so it proves nothing
// about a person; the passkey record does.

const approvalModePasskey = "passkey"

// ApprovalPolicy, installed by the command layer, returns the signed approval mode and the passkeys
// that count. Nil means typed codes (library and test use).
var ApprovalPolicy func() (mode string, keys []passkey.Key)

// ErrPasskeyRequired is returned when an approval lacks a passkey record that covers it.
var ErrPasskeyRequired = errors.New("BAP POLICY DENIAL: this needs a passkey approval")

func passkeyMode() (bool, []passkey.Key) {
	if ApprovalPolicy == nil {
		return false, nil
	}
	mode, keys := ApprovalPolicy()
	return mode == approvalModePasskey, keys
}

// needsApprovalNow answers from the current policy, never from how the permit says it was made.
// checks carry resolved resources.
func needsApprovalNow(pol *PermissionPolicy, checks []ZSPActionCheck, command, workspace, shell string) bool {
	var actions, resources []string
	var all PolicyEvaluation
	for _, c := range checks {
		actions, resources = append(actions, c.Action), append(resources, c.CanonicalResource)
		ev := pol.Evaluate([]string{c.Action}, []string{c.CanonicalResource})
		all.NeedsApproval = append(all.NeedsApproval, ev.NeedsApproval...)
		all.Denied = append(all.Denied, ev.Denied...)
	}
	if len(all.Denied) > 0 {
		return true
	}
	if len(all.NeedsApproval) == 0 {
		return false
	}
	// An administrator's program exception is signed policy, so it needs no person.
	return !(matchProgramException(command, workspace, shell) != nil && exceptionLifts(pol, actions, resources, all))
}

// checkGrantApproval refuses a permit whose use needs a person and has no record that covers it.
func checkGrantApproval(g *types.TaskGrant, checks []ZSPActionCheck, command string, needsApproval bool, now time.Time) error {
	on, keys := passkeyMode()
	if !on || !needsApproval {
		return nil
	}
	if g.Approval == nil {
		return fmt.Errorf("%w: the permit carries none", ErrPasskeyRequired)
	}
	rec := *g.Approval
	if err := passkey.Verify(rec, keys); err != nil {
		return fmt.Errorf("%w: %w", ErrPasskeyRequired, err)
	}
	if passkey.Expired(rec, now) {
		return fmt.Errorf("%w: the approval has expired", ErrPasskeyRequired)
	}
	r := rec.Request
	if r.Session == "" || (r.Session != g.SessionID && r.Session != g.RequestingSessionID) {
		return fmt.Errorf("%w: the approval is for another session", ErrPasskeyRequired)
	}
	if r.Command != "" && r.Command != command {
		return fmt.Errorf("%w: the approval is for another command", ErrPasskeyRequired)
	}
	return recordCovers(r, checks)
}

// recordCovers says whether every action and resource being used is in the signed request.
func recordCovers(r passkey.Request, checks []ZSPActionCheck) error {
	for _, c := range checks {
		if !slices.ContainsFunc(r.Actions, func(a string) bool { return actionMatchesGrant(a, c.Action) }) ||
			!slices.ContainsFunc(r.Resources, func(a string) bool { return resourceMatchesGrant(a, c.CanonicalResource) }) {
			return fmt.Errorf("%w: the approval does not cover %s on %s", ErrPasskeyRequired, c.Action, c.CanonicalResource)
		}
	}
	return nil
}

// recordAnswers checks that rec is a good approval of exactly the pending request p.
func recordAnswers(rec passkey.Record, p PendingApproval, now time.Time) error {
	_, keys := passkeyMode()
	if err := passkey.Verify(rec, keys); err != nil {
		return fmt.Errorf("%w: %w", ErrPasskeyRequired, err)
	}
	r := rec.Request
	// Each attempt is filed as "<pending id>_<random>", so that asking again does not collide.
	attemptOf, _, _ := strings.Cut(r.RequestID, "_")
	if passkey.Expired(rec, now) || attemptOf != p.ID || r.Session != p.SessionID || r.Command != p.Command ||
		!slices.Equal(r.Actions, p.Actions) || !slices.Equal(r.Resources, p.Resources) {
		return fmt.Errorf("%w: the approval is not of this request", ErrPasskeyRequired)
	}
	return nil
}
