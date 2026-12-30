package layers

import (
	"maps"
	"slices"
)

// Controls are what a level is set on. The ids are part of the signed format: keep them stable.
const (
	ControlInspect          = "inspect"
	ControlGitLocal         = "git-local"
	ControlGitSync          = "git-sync"
	ControlWorkspaceEdit    = "workspace-edit"
	ControlBuildTest        = "build-test"
	ControlGitRewrite       = "git-rewrite"
	ControlGitPush          = "git-push"
	ControlInterpreters     = "interpreters"
	ControlNetworkEgress    = "network-egress"
	ControlDestructiveAdmin = "destructive-admin"
	ControlUnmatched        = "unmatched" // an action no other control matches
	ControlExfilTools       = "exfil-tools"
	ControlInstallers       = "installers"
	ControlPublicRegistry   = "public-registry"

	ControlHooksDisabled = "hooks-disabled"
	ControlAuditMode     = "audit-mode"
	ControlDevOverride   = "dev-override"
	ControlInsecureTLS   = "insecure-tls"
	ControlAutoApprove   = "auto-approve"

	FloorCredentials = "floor.credentials"
	FloorPolicyFiles = "floor.policy-files"
)

// FloorControls are always Deny, in code. No layer or exception changes them.
var FloorControls = []string{FloorCredentials, FloorPolicyFiles}

// SwitchControls turn a protection off, so they are only allow or deny.
var SwitchControls = []string{ControlHooksDisabled, ControlAuditMode, ControlDevOverride, ControlInsecureTLS, ControlAutoApprove}

// Controls returns every control a level can be set on.
func Controls() []string { return slices.Sorted(maps.Keys(Baseline("").Rules)) }

// IsFloor reports whether a control is fixed.
func IsFloor(id string) bool { return slices.Contains(FloorControls, id) }

func isSwitch(id string) bool { return slices.Contains(SwitchControls, id) }

// Baseline is the Realm layer a new Realm starts with: every rule locked, everything not listed refused.
// The caller sets Version and ExpiresAt.
func Baseline(realmID string) Layer {
	rules := map[string]RealmRule{}
	add := func(level Level, controls ...string) {
		for _, c := range controls {
			rules[c] = RealmRule{Level: level, Mode: ModeLocked}
		}
	}
	add(Allow, ControlInspect, ControlGitLocal, ControlGitSync, ControlWorkspaceEdit, ControlBuildTest)
	add(Typed, ControlGitRewrite, ControlGitPush, ControlInterpreters, ControlNetworkEgress, ControlDestructiveAdmin, ControlUnmatched)
	add(Deny, ControlExfilTools, ControlInstallers, ControlPublicRegistry)
	add(Deny, SwitchControls...)
	return Layer{Node: realmID, Kind: KindRealm, Rules: rules}
}
