package authz

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
	"bap-layers"
)

// A permit for an action at passkey level must carry that person's signed approval. The permit's own
// HMAC is made with a secret on this machine, so it proves nothing about a person; the passkey record
// does.

// ApproverKeys, installed by the command layer, returns the signed passkeys that count on this machine.
var ApproverKeys func() []passkey.Key

// ErrPasskeyRequired is returned when an approval lacks a passkey record that covers it.
var ErrPasskeyRequired = errors.New("BAP POLICY DENIAL: this needs a passkey approval")

// PasskeyMode reports whether any level on this machine asks for a passkey, and the keys that count.
// It governs what has no single decision behind it: trusted folders, saved rules, windows.
func PasskeyMode() (bool, []passkey.Key) {
	st, now := currentLayers(), time.Now()
	for _, id := range controlIDs() {
		if layers.Evaluate(st, []string{id}, now).Level == layers.Passkey {
			if ApproverKeys == nil {
				return true, nil
			}
			return true, ApproverKeys()
		}
	}
	return false, nil
}

// RequiresPasskey reports whether any of these actions on these resources is at passkey level.
func RequiresPasskey(actions, resources []string) bool {
	p, err := DefaultPermissionPolicy()
	return err != nil || p.requiresPasskey(actions, resources)
}

func (p *PermissionPolicy) requiresPasskey(actions, resources []string) bool {
	return slices.ContainsFunc(p.Evaluate(actions, resources).Decisions, func(d PairDecision) bool { return d.Passkey })
}

func passkeyMode() (bool, []passkey.Key) { return PasskeyMode() }

// needsApprovalNow answers from the current policy, never from how the permit says it was made.
// checks carry resolved resources.
func needsApprovalNow(pol *PermissionPolicy, checks []ZSPActionCheck, command, workspace, shell string) bool {
	for _, c := range checks {
		ev := pol.Evaluate([]string{c.Action}, []string{c.CanonicalResource})
		if len(ev.Denied) > 0 || len(ev.NeedsApproval) > 0 {
			return true
		}
	}
	return false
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
