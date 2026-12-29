package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FleetAssetID is the pseudo asset used to address the fleet-wide default.
const FleetAssetID = "*"

// AssetOverride is a per-machine override of fleet enforcement settings. Overrides are keyed
// by the machine's asset id (hardware-derived), not by registered agent, so re-registering a
// client does not shed or change them.
type AssetOverride struct {
	ZSPReadExempt *bool  `json:"zsp_read_exempt,omitempty"`
	UpdatedAt     string `json:"updated_at"`
	UpdatedBy     string `json:"updated_by,omitempty"`
}

// SettingsSnapshot is the admin-facing view of all enforcement settings.
type SettingsSnapshot struct {
	Version           uint64                   `json:"version"`
	FleetReadExempt   bool                     `json:"fleet_zsp_read_exempt"`
	PromptCapture     string                   `json:"prompt_capture"` // required (default) | user_controlled | off
	AssetOverrides    map[string]AssetOverride `json:"asset_overrides"`
	EnrolledAssets    map[string]string        `json:"enrolled_assets"`              // instance id -> asset id (find ids for overrides here)
	ApprovedEffects   map[string][]string      `json:"approved_effects"`             // asset id -> effects approved from recommendations
	PermissionTiers   map[string]string        `json:"permission_tiers"`             // every toggle -> effective tier
	PermissionSet     map[string]string        `json:"permission_changed,omitempty"` // only toggles set away from default
	PermissionCatalog []PermissionToggle       `json:"permission_catalog"`
	PermissionPresets []PermissionPreset       `json:"permission_presets"`
	WriteApproval     WriteApprovalSettings    `json:"write_approval"` // who may approve a degraded write
	GrantRules        GrantRules               `json:"grant_rules"`    // which agents may be given which grants
	Danger            DangerSnapshot           `json:"danger"`         // loosening options switched on per machine
	ProgramExceptions []ProgramException       `json:"program_exceptions"`
	SensitivePaths    []string                 `json:"sensitive_paths"`
	ApprovalMode      string                   `json:"approval_mode"` // typed_code (default) | passkey
}

type persistedSettings struct {
	Version         uint64                            `json:"version"`
	FleetReadExempt bool                              `json:"fleet_zsp_read_exempt"`
	PromptCapture   string                            `json:"prompt_capture,omitempty"`
	PermissionTiers map[string]string                 `json:"permission_tiers,omitempty"`
	AssetOverrides  map[string]AssetOverride          `json:"asset_overrides"`
	EnrolledAssets  map[string]string                 `json:"enrolled_assets,omitempty"`
	ApprovedEffects map[string][]string               `json:"approved_effects,omitempty"`
	Recommendations []Recommendation                  `json:"recommendations,omitempty"`
	WriteApproval   *WriteApprovalSettings            `json:"write_approval,omitempty"`
	GrantRules      *GrantRules                       `json:"grant_rules,omitempty"`
	Danger          map[string]map[string]DangerEntry `json:"danger,omitempty"`
	AgentApprovals  map[string]AgentApproval          `json:"agent_approvals,omitempty"`
	AgentRoles      map[string]AgentRole              `json:"agent_roles,omitempty"`

	ProgramExceptions []ProgramException `json:"program_exceptions,omitempty"`
	SensitivePaths    []string           `json:"sensitive_paths,omitempty"`
	ApprovalMode      string             `json:"approval_mode,omitempty"`
}

// EnrolledAssetFor derives the asset id for an enrolled workstation: the hardware id it
// reported at enrollment, or a stable id derived from its instance id when it reported none.
func EnrolledAssetFor(instanceID, reportedAssetID string) string {
	if a := strings.TrimSpace(reportedAssetID); a != "" && len(a) <= 128 {
		return a
	}
	return "inst:" + strings.TrimSpace(instanceID)
}

// BindEnrolledAsset records the asset id of an authenticated enrollment (OTC register or OIDC
// login). Authenticated re-enrollment may rebind; unauthenticated callers can never reach it.
func (s *Store) BindEnrolledAsset(instanceID, reportedAssetID string) string {
	asset := EnrolledAssetFor(instanceID, reportedAssetID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enrolledAssets == nil {
		s.enrolledAssets = map[string]string{}
	}
	// An older client re-enrolling reports no hardware id. That must never downgrade a machine's
	// existing binding to an id derived from its instance name (the pinned client would then
	// reject every bundle it is sent).
	if strings.TrimSpace(reportedAssetID) == "" {
		if cur, ok := s.enrolledAssets[instanceID]; ok && cur != "" {
			return cur
		}
	}
	if s.enrolledAssets[instanceID] != asset {
		s.enrolledAssets[instanceID] = asset
		_ = s.saveSettingsLocked()
	}
	return asset
}

// AssetKnown reports whether an enrolled workstation is bound to assetID. Overrides may only be
// set for machines this control plane actually knows, so a typo or a stale id cannot silently
// create a rule that no machine will ever receive (or that a future machine could inherit).
func (s *Store) AssetKnown(assetID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.enrolledAssets {
		if a == assetID {
			return true
		}
	}
	return false
}

// EnrolledAsset returns the asset bound to an enrolled workstation instance.
func (s *Store) EnrolledAsset(instanceID string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.enrolledAssets[instanceID]
	return a, ok
}

// RotateSigner swaps in a rotated signer (the old key signed the link).
func (s *Store) RotateSigner(next *Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signer = next
	s.bumpLocked() // new signatures must be fetched by every client
	_ = s.saveSettingsLocked()
}

// EnsureVersionAtLeast raises the policy version to at least v. A control plane on an ephemeral
// disk (Render, containers) loses its persisted counter on every redeploy; clients refuse any
// version lower than the one they hold (rollback protection), so a counter that restarts at 1 would
// strand the whole fleet on old rules. Seeding the counter from the wall clock at startup keeps it
// monotonic across redeploys without any storage.
func (s *Store) EnsureVersionAtLeast(v uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle.Version >= v {
		return
	}
	s.bundle.Version = v
	s.bundle.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.saveSettingsLocked()
}

// EnablePersistence stores settings in path and restores them now. The version counter is
// restored too (and advanced by one) so a restart never moves it backwards: clients refuse
// rollbacks, so a reset counter would strand them on stale rules.
func (s *Store) EnablePersistence(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settingsPath = path
	ps, err := readPersistedSettingsWithRetry(path)
	if os.IsNotExist(err) {
		// First start must prove that persistence is writable; never silently announce success
		// with settings that cannot survive a restart.
		return s.saveSettingsLocked()
	}
	if err != nil {
		return err
	}
	s.bundle.ZSPReadExempt = ps.FleetReadExempt
	s.bundle.PromptCapture = NormalizePromptCapture(ps.PromptCapture)
	s.bundle.PermissionTiers = normalizePermissionTiers(ps.PermissionTiers)
	s.bundle.ProgramExceptions = ps.ProgramExceptions
	s.bundle.SensitivePaths = ps.SensitivePaths
	s.bundle.ApprovalMode = ps.ApprovalMode
	if ps.AssetOverrides != nil {
		s.assetOverrides = ps.AssetOverrides
	}
	if ps.EnrolledAssets != nil {
		s.enrolledAssets = ps.EnrolledAssets
	}
	if ps.ApprovedEffects != nil {
		s.approvedEffects = ps.ApprovedEffects
	}
	if ps.Recommendations != nil {
		s.recommendations = ps.Recommendations
	}
	s.writeApproval = ps.WriteApproval
	s.grantRules = ps.GrantRules
	s.dangerOn = ps.Danger
	s.agentApprovals = ps.AgentApprovals
	s.agentRoles = ps.AgentRoles
	if ps.Version >= s.bundle.Version {
		s.bundle.Version = ps.Version + 1
	}
	s.bundle.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveSettingsLocked()
}

// readPersistedSettingsWithRetry handles Windows file-sharing races where another process/goroutine
// has the settings file open or is in the middle of renaming over it.
func readPersistedSettingsWithRetry(path string) (*persistedSettings, error) {
	var lastErr error
	for attempt := 0; attempt < 40; attempt++ {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, err
			}
			lastErr = err
			time.Sleep(time.Duration(5+attempt) * time.Millisecond)
			continue
		}
		if len(data) == 0 {
			lastErr = fmt.Errorf("empty settings file %s", path)
			time.Sleep(time.Duration(5+attempt) * time.Millisecond)
			continue
		}
		var ps persistedSettings
		if err := json.Unmarshal(data, &ps); err != nil {
			lastErr = fmt.Errorf("corrupt policy settings %s: %w", path, err)
			time.Sleep(time.Duration(5+attempt) * time.Millisecond)
			continue
		}
		return &ps, nil
	}
	return nil, lastErr
}

func (s *Store) saveSettingsLocked() error {
	if s.settingsPath == "" {
		return nil
	}
	ps := persistedSettings{Version: s.bundle.Version, FleetReadExempt: s.bundle.ZSPReadExempt, PromptCapture: s.bundle.PromptCapture, PermissionTiers: s.bundle.PermissionTiers, AssetOverrides: s.assetOverrides, EnrolledAssets: s.enrolledAssets,
		ApprovedEffects: s.approvedEffects, Recommendations: s.recommendations, WriteApproval: s.writeApproval, GrantRules: s.grantRules, Danger: s.dangerOn, AgentApprovals: s.agentApprovals, AgentRoles: s.agentRoles, ProgramExceptions: s.bundle.ProgramExceptions, SensitivePaths: s.bundle.SensitivePaths, ApprovalMode: s.bundle.ApprovalMode}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.settingsPath), 0700); err != nil {
		return err
	}
	// A unique temp file per write: two control planes pointed at one directory (tests, a
	// misconfigured second instance) must never collide on a shared ".tmp" name.
	tmpFile, err := os.CreateTemp(filepath.Dir(s.settingsPath), "policy-settings-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Windows refuses to replace a file that another writer/reader has open for a moment; the
	// replacement succeeds as soon as they let go, so retry briefly before giving up.
	var renameErr error
	for attempt := 0; attempt < 40; attempt++ {
		if renameErr = os.Rename(tmp, s.settingsPath); renameErr == nil {
			return nil
		}
		time.Sleep(time.Duration(5+attempt) * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return renameErr
}

func (s *Store) bumpLocked() {
	s.bundle.Version++
	s.bundle.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.bundle.Signature = SignBundle(s.bundle.Version, s.bundle.Digest, s.bundle.KillSwitch, s.signingKey)
}

// SetReadExempt sets the ZSP read-exemption for the fleet (assetID "" or "*") or one asset.
// Every change advances the single global version so clients see it on their next sync.
func (s *Store) SetReadExempt(assetID string, exempt bool, by string) (Bundle, error) {
	assetID = strings.TrimSpace(assetID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if assetID == "" || assetID == FleetAssetID {
		s.bundle.ZSPReadExempt = exempt
	} else {
		if s.assetOverrides == nil {
			s.assetOverrides = map[string]AssetOverride{}
		}
		v := exempt
		s.assetOverrides[assetID] = AssetOverride{ZSPReadExempt: &v, UpdatedAt: time.Now().UTC().Format(time.RFC3339), UpdatedBy: by}
	}
	s.bumpLocked()
	return s.bundle, s.saveSettingsLocked()
}

// Prompt capture modes. The default (stored as "") is PromptCaptureRequired: prompts are always
// reported and no local setting can turn that off.
const (
	PromptCaptureRequired       = "required"
	PromptCaptureUserControlled = "user_controlled"
	PromptCaptureOff            = "off"
)

// ValidPromptCapture reports whether mode is a recognised prompt-capture mode.
func ValidPromptCapture(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case PromptCaptureRequired, PromptCaptureUserControlled, PromptCaptureOff:
		return true
	}
	return false
}

// NormalizePromptCapture maps a mode to its stored form: "" for the default (required), so the
// signed payload of an untouched fleet is unchanged. Unknown values fall back to the default.
func NormalizePromptCapture(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case PromptCaptureUserControlled:
		return PromptCaptureUserControlled
	case PromptCaptureOff:
		return PromptCaptureOff
	}
	return ""
}

// PromptCaptureMode returns the effective fleet mode (never empty).
func (s *Store) PromptCaptureMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.bundle.PromptCapture == "" {
		return PromptCaptureRequired
	}
	return s.bundle.PromptCapture
}

// SetPromptCapture sets the fleet-wide prompt-capture mode and advances the policy version so
// every client picks it up on its next sync.
func (s *Store) SetPromptCapture(mode string) (Bundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundle.PromptCapture = NormalizePromptCapture(mode)
	s.bumpLocked()
	return s.bundle, s.saveSettingsLocked()
}

// ClearAssetOverride removes a machine's override so it follows the fleet default again.
func (s *Store) ClearAssetOverride(assetID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assetOverrides[assetID]; !ok {
		return false, nil
	}
	delete(s.assetOverrides, assetID)
	s.bumpLocked()
	return true, s.saveSettingsLocked()
}

// Settings returns a copy of the current settings for the admin API.
func (s *Store) Settings() SettingsSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pc := s.bundle.PromptCapture
	if pc == "" {
		pc = PromptCaptureRequired
	}
	out := SettingsSnapshot{Version: s.bundle.Version, FleetReadExempt: s.bundle.ZSPReadExempt, PromptCapture: pc, AssetOverrides: map[string]AssetOverride{}, EnrolledAssets: map[string]string{}, ApprovedEffects: map[string][]string{}, WriteApproval: effectiveWriteApproval(s.writeApproval), GrantRules: s.grantRulesLocked()}
	out.Danger = s.dangerSnapshotLocked()
	for asset, effects := range s.approvedEffects {
		out.ApprovedEffects[asset] = append([]string(nil), effects...)
	}
	out.PermissionCatalog, out.PermissionPresets = PermissionCatalog()
	out.PermissionTiers = map[string]string{}
	for _, t := range permissionCatalog {
		out.PermissionTiers[t.ID] = t.Default
	}
	for id, tier := range s.bundle.PermissionTiers {
		out.PermissionTiers[id] = tier
	}
	out.PermissionSet = copyTiers(s.bundle.PermissionTiers)
	out.ProgramExceptions = append([]ProgramException{}, s.bundle.ProgramExceptions...)
	out.SensitivePaths = append([]string{}, s.bundle.SensitivePaths...)
	out.ApprovalMode = effectiveApprovalMode(s.bundle.ApprovalMode)
	for inst, a := range s.enrolledAssets {
		out.EnrolledAssets[inst] = a
	}
	ids := make([]string, 0, len(s.assetOverrides))
	for id := range s.assetOverrides {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		out.AssetOverrides[id] = s.assetOverrides[id]
	}
	return out
}

// applyAssetOverride returns b with the asset's overrides applied. Caller holds s.mu.
func (s *Store) applyAssetOverride(b Bundle, assetID string) Bundle {
	if ov, ok := s.assetOverrides[assetID]; ok && assetID != "" && ov.ZSPReadExempt != nil {
		b.ZSPReadExempt = *ov.ZSPReadExempt
	}
	b.ApprovedEffects = nil
	if assetID != "" && len(s.approvedEffects[assetID]) > 0 {
		b.ApprovedEffects = append([]string(nil), s.approvedEffects[assetID]...)
	}
	return b
}
