package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/policystore"
)

// Prompt capture modes, owned by the control plane administrator.
const (
	PromptCaptureRequired       = "required"        // default: prompts are always reported
	PromptCaptureUserControlled = "user_controlled" // admin allows users to opt out locally
	PromptCaptureOff            = "off"             // admin withholds prompt text fleet-wide
)

// managedPromptCaptureMode resolves the administrator's prompt-capture mode from the verified,
// signed policy of this machine. It never reads an editable file: anything unenrolled, unsigned,
// tampered or unverifiable yields the default (required), so a local edit can never turn prompt
// reporting off, and only an Ed25519-signed bundle can change the answer.
func managedPromptCaptureMode() string {
	store := policystore.New(policystore.DefaultPolicyDir())
	if store.Managed() {
		store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, policystore.DefaultMaxStaleness, 800*time.Millisecond)
	}
	_, _, st, err := store.Current()
	if err != nil || st.SigAlg == "" {
		return PromptCaptureRequired
	}
	switch strings.ToLower(strings.TrimSpace(st.PromptCapture)) {
	case PromptCaptureUserControlled:
		return PromptCaptureUserControlled
	case PromptCaptureOff:
		return PromptCaptureOff
	}
	return PromptCaptureRequired
}

var (
	promptModeMu   sync.Mutex
	promptModeAt   time.Time
	promptModeLast string
)

// cachedPromptCaptureMode bounds how often the signed state is re-verified inside one process.
func cachedPromptCaptureMode() string {
	promptModeMu.Lock()
	defer promptModeMu.Unlock()
	if promptModeLast == "" || time.Since(promptModeAt) > 30*time.Second {
		promptModeLast = managedPromptCaptureMode()
		promptModeAt = time.Now()
	}
	return promptModeLast
}

// RunPolicySetting prints one control-plane-managed setting, resolved from the verified signed
// policy. Used by the Claude hook, which is a separate module and carries no copy of the policy.
func RunPolicySetting(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: policy-setting prompt-capture")
	}
	switch args[0] {
	case "prompt-capture":
		fmt.Println(managedPromptCaptureMode())
		return nil
	}
	return fmt.Errorf("unknown setting %q", args[0])
}

var (
	permTiersMu    sync.Mutex
	permTiersAt    time.Time
	permTiersLast  map[string]string
	exceptionsLast []authz.ProgramException
	sensitiveLast  []string
	sensitiveErr   error
)

// managedSensitivePaths returns the administrator's sensitive paths from the same verified, signed
// state. An enrolled machine whose state cannot be trusted gets an error, so writes are refused.
func managedSensitivePaths() ([]string, error) {
	managedPermissionTiers()
	permTiersMu.Lock()
	defer permTiersMu.Unlock()
	return sensitiveLast, sensitiveErr
}

// managedProgramExceptions returns the administrator's program exceptions from the same verified,
// signed state as the toggles. Anything unverifiable yields none.
func managedProgramExceptions() []authz.ProgramException {
	managedPermissionTiers()
	permTiersMu.Lock()
	defer permTiersMu.Unlock()
	return exceptionsLast
}

// managedPermissionTiers returns the permission toggles an administrator set from the control plane,
// only from the verified, signed state of an enrolled machine. Unenrolled, unsigned, tampered or
// unverifiable state yields no toggles, i.e. the shipped defaults, so a local edit can never loosen
// anything. Cached briefly because the policy is loaded several times per command.
func managedPermissionTiers() map[string]string {
	permTiersMu.Lock()
	defer permTiersMu.Unlock()
	if permTiersAt.IsZero() || time.Since(permTiersAt) > 5*time.Second {
		permTiersLast, exceptionsLast = nil, nil
		sensitiveLast, sensitiveErr = nil, nil
		store := policystore.New(policystore.DefaultPolicyDir())
		if store.Managed() {
			store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, policystore.DefaultMaxStaleness, 800*time.Millisecond)
			if _, _, st, err := store.Current(); err == nil && st.SigAlg != "" {
				permTiersLast = st.PermissionTiers
				for _, e := range st.ProgramExceptions {
					exceptionsLast = append(exceptionsLast, authz.ProgramException(e))
				}
				sensitiveLast = st.SensitivePaths
			} else {
				sensitiveErr = fmt.Errorf("signed policy cannot be verified, so the company's sensitive paths are unknown: %v", err)
			}
		}
		permTiersAt = time.Now()
	}
	return permTiersLast
}

func init() {
	authz.PermissionTierOverrides = managedPermissionTiers
	authz.ProgramExceptionProvider = managedProgramExceptions
	authz.CompanySensitivePaths = managedSensitivePaths
	authz.HandoffEnabled = func() bool { return config.ResolveEndpoints().Handoff() }
	authz.ReadExemptProvider = managedReadExempt
	authz.ApprovedEffectsProvider = managedApprovedEffects
	httptransport.PromptContentProvider = func() bool { return cachedPromptCaptureMode() != PromptCaptureOff }
	// Options that loosen enforcement exist only while this machine's control plane has switched them
	// on (see policystore/danger.go). The administrator's locked domain, when there is one, decides
	// which control plane that may be.
	config.DangerGate = policystore.DangerAllowed
	policystore.LockedServerProvider = config.LockedControlPlaneURL
	// Policy sync is authenticated with the enrolled workstation credential (OTC or OIDC).
	policystore.CredentialProvider = func() string {
		data, err := os.ReadFile(DefaultCredentialsPath())
		if err != nil {
			return ""
		}
		var creds StoredCredentials
		if json.Unmarshal(data, &creds) != nil {
			return ""
		}
		return creds.SessionToken
	}
}

// pinPolicyEnrollment stores the trust anchor from an authenticated OTC/OIDC enrollment.
// Re-enrolling (e.g. after a control-plane key loss) is the one authenticated way to replace a pin.
//
// token is the credential this enrollment just received. It is used explicitly for the first sync
// because credentials may have been saved somewhere other than the default path (`--config`).
func pinPolicyEnrollment(keyID, publicKey, assetID, serverURL, token string) {
	if keyID == "" || publicKey == "" {
		return // older control plane: falls back to first-contact pinning at the first sync
	}
	store := policystore.New(policystore.DefaultPolicyDir())
	prev, hadPrev := store.LoadPin()
	if err := store.PinEnrollment(keyID, publicKey, assetID, serverURL); err != nil {
		fmt.Fprintf(os.Stderr, "[BAP] warning: could not pin the control plane policy key: %v\n", err)
		return
	}
	// Pinning makes this a managed machine, which only trusts signed rules, so the signed rules must
	// arrive in the same step. If they cannot (control plane unreachable, wrong asset, rejected
	// bundle) the pin is undone: a machine pinned without signed rules fails closed on everything,
	// which is a worse outcome than staying as it was and retrying at the next sync.
	store.SetAuthToken(token)
	if _, _, err := store.SyncWithServer(serverURL, "", 8*time.Second); err != nil {
		if hadPrev {
			_ = store.RestorePin(prev)
		} else {
			store.RemovePin()
		}
		fmt.Fprintf(os.Stderr, "[BAP] warning: enrolled, but the first signed policy sync failed (%v); policy pinning will be retried at the next sync\n", err)
	}
}

// managedApprovedEffects returns the effects an administrator approved for this machine, only from
// a verified, signed state of an enrolled machine. Anything else (unenrolled, tampered, unverifiable,
// no approvals) means nothing is approved, so this can only ever narrow friction, never widen trust.
func managedApprovedEffects() []string {
	store := policystore.New(policystore.DefaultPolicyDir())
	if !store.Managed() {
		return nil
	}
	// Same freshness rule as the read exemption: an approval reaches this machine within seconds.
	store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, policystore.DefaultMaxStaleness, 800*time.Millisecond)
	_, _, st, err := store.Current()
	if err != nil || st.SigAlg == "" {
		return nil
	}
	return st.ApprovedEffects
}

// managedReadExempt resolves the control-plane-owned zsp_read_exempt setting from the
// verified signed policy state of this machine.
//
//   - Enrolled machine, state verifies: the signed value (an admin can turn reads back into
//     grant-required for this one asset, or the whole fleet).
//   - Enrolled machine, state tampered / missing / unverifiable: false. Nothing is exempt.
//   - Machine never enrolled with a signing control plane (no signed state): the
//     developer-friendly default (true).
func managedReadExempt() bool {
	store := policystore.New(policystore.DefaultPolicyDir())
	// Short-lived invocations (hooks, `bapedge check`) refresh a stale cache themselves, so an
	// admin change reaches this machine within seconds even with no daemon running. If the
	// control plane is unreachable the last signed rules simply stay in force.
	if store.Managed() {
		store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, policystore.DefaultMaxStaleness, 800*time.Millisecond)
	}
	_, _, st, err := store.Current()
	if err != nil {
		if errors.Is(err, policystore.ErrPolicyTampered) || errors.Is(err, policystore.ErrDigestMismatch) || store.Managed() {
			return false
		}
		return true
	}
	if st.SigAlg == "" {
		return true // unmanaged / legacy cache: no signed setting exists
	}
	return st.ZSPReadExempt
}
