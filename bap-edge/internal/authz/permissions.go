package authz

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/passkey"
)

// PathPermission represents user-authorized access to a cross-folder directory or file.
type PathPermission struct {
	Path      string    `json:"path"`
	Actions   []string  `json:"actions"` // "write", "delete", "all"
	Scope     string    `json:"scope"`   // "once", "session", "project", "global"
	GrantedAt time.Time `json:"granted_at"`
	GrantedBy string    `json:"granted_by"`
	SessionID string    `json:"session_id,omitempty"`
	Until     time.Time `json:"until"`
	// Approval is the passkey record that granted this, which passkey mode requires.
	Approval *passkey.Record `json:"approval,omitempty"`
}

// sessionTrust is how long a session-scoped grant lasts: its file outlives the session.
const sessionTrust = 24 * time.Hour

// Live reports whether the grant still holds. One with no expiry, or with one further off than the
// longest that can be asked for, never does.
func (p PathPermission) Live() bool {
	now := time.Now()
	return now.Before(p.Until) && p.Until.Before(now.AddDate(0, 12, 1))
}

// PermissionsStore encapsulates persistent trusted paths for a scope.
type PermissionsStore struct {
	TrustedPaths []PathPermission `json:"trusted_paths"`
}

// GetGlobalPermissionsPath returns the path to the machine-wide permissions file (~/.bap/global_permissions.json).
func GetGlobalPermissionsPath() string {
	if env := os.Getenv("BAP_GLOBAL_PERMISSIONS"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		p := filepath.Join(home, ".bap", "global_permissions.json")
		dir := filepath.Dir(p)
		if mkErr := os.MkdirAll(dir, 0700); mkErr == nil {
			return p
		}
	}
	return filepath.Join(".bap", "global_permissions.json")
}

// GetProjectPermissionsPath returns the path to the workspace-level permissions file (<workspace>/.bap/project_permissions.json).
func GetProjectPermissionsPath(workspaceRoot string) string {
	if workspaceRoot == "" {
		workspaceRoot = GetWorkspaceRoot()
	}
	return filepath.Join(workspaceRoot, ".bap", "project_permissions.json")
}

// GetSessionPermissionsPath returns the path to the session-scoped approvals file.
func GetSessionPermissionsPath(workspaceRoot, sessionID string) string {
	if workspaceRoot == "" {
		workspaceRoot = GetWorkspaceRoot()
	}
	if sessionID == "" {
		sessionID = "default"
	}
	safeID := strings.ReplaceAll(sessionID, ":", "_")
	safeID = strings.ReplaceAll(safeID, "/", "_")
	safeID = strings.ReplaceAll(safeID, "\\", "_")
	return filepath.Join(workspaceRoot, ".bap", fmt.Sprintf("approvals_%s.json", safeID))
}

func readPermissionsFile(filePath string) []PathPermission {
	data, err := os.ReadFile(filePath)
	if err != nil {
		fallback := filepath.Join(".bap", filepath.Base(filePath))
		data, err = os.ReadFile(fallback)
		if err != nil {
			return nil
		}
	}

	var store PermissionsStore
	if err := json.Unmarshal(data, &store); err == nil && len(store.TrustedPaths) > 0 {
		return store.TrustedPaths
	}

	// Also support legacy session approval schema: { "approved_commands": {...}, "approved_paths": [...] }
	var legacy struct {
		ApprovedPaths []PathPermission `json:"approved_paths"`
	}
	if err := json.Unmarshal(data, &legacy); err == nil && len(legacy.ApprovedPaths) > 0 {
		return legacy.ApprovedPaths
	}

	return nil
}

func writePermissionsFile(filePath string, perms []PathPermission) error {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		fallback := filepath.Join(".bap", filepath.Base(filePath))
		_ = os.MkdirAll(".bap", 0700)
		store := PermissionsStore{TrustedPaths: perms}
		data, _ := json.MarshalIndent(store, "", "  ")
		return os.WriteFile(fallback, data, 0600)
	}
	store := PermissionsStore{TrustedPaths: perms}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(filePath), 0700)
	if err := os.WriteFile(filePath, data, 0600); err != nil {
		fallback := filepath.Join(".bap", filepath.Base(filePath))
		_ = os.MkdirAll(".bap", 0700)
		return os.WriteFile(fallback, data, 0600)
	}
	return nil
}

// IsPathCovered checks if targetPath is covered by trustedPath (exact match or subdirectory).
func IsPathCovered(trustedPath, targetPath string) bool {
	if trustedPath == "" || targetPath == "" {
		return false
	}
	cleanTrusted := ResolveCanonicalPath(trustedPath, "")
	if cleanTrusted == "" {
		cleanTrusted = filepath.Clean(trustedPath)
	}
	cleanTarget := ResolveCanonicalPath(targetPath, "")
	if cleanTarget == "" {
		cleanTarget = filepath.Clean(targetPath)
	}

	if strings.EqualFold(cleanTrusted, cleanTarget) {
		return true
	}

	rel, err := filepath.Rel(cleanTrusted, cleanTarget)
	if err != nil {
		return false
	}
	if rel == "." || (!strings.HasPrefix(rel, "..") && !strings.HasPrefix(rel, "/") && !strings.HasPrefix(rel, "\\")) {
		return true
	}
	return false
}

// DevOverrideActive is registered by the cmd package so the authz layer can honor the
// human-activated developer override without an import cycle. Nil means "never active".
var DevOverrideActive func() bool

// isCredentialStorePath reports whether a path names a secret store that no override or trust
// grant may ever unlock (.env files, cloud credentials, SSH keys).
func isCredentialStorePath(p string) bool {
	if IsBAPAuthorityPath(p) {
		return true
	}
	n := strings.ToLower(filepath.ToSlash(p))
	for _, marker := range []string{"/.env", ".env.", "/.aws", "/.ssh", "id_rsa", "id_ed25519"} {
		if strings.Contains(n, marker) {
			return true
		}
	}
	return strings.HasSuffix(n, ".env")
}

// isOverrideExcludedPath reports targets the developer override must never pre-approve:
// filesystem/drive roots, the user's home directory itself, and OS system directories.
// A developer override is for working across sibling projects, not for `rm -rf /`.
func isOverrideExcludedPath(p string) bool {
	clean := filepath.Clean(p)
	if filepath.Dir(clean) == clean { // "/" or "C:\"
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if strings.EqualFold(clean, filepath.Clean(home)) {
			return true
		}
		if resolved, rErr := filepath.EvalSymlinks(home); rErr == nil && strings.EqualFold(clean, filepath.Clean(resolved)) {
			return true
		}
	}
	n := strings.ToLower(filepath.ToSlash(clean))
	for _, sys := range []string{"/etc", "/usr", "/bin", "/sbin", "/boot", "/sys", "/proc", "/var/lib", "/private/etc", "/private/var/db", "/system", "/library", "c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata"} {
		if n == sys || strings.HasPrefix(n, sys+"/") {
			return true
		}
	}
	return false
}

// IsTargetAuthorized checks whether cross-folder operations on targetPath with action are authorized
// across Session, Project, or Global scopes.
func IsTargetAuthorized(workspaceRoot, sessionID, targetPath, action string) (bool, string) {
	if targetPath == "" {
		return false, ""
	}
	normAction := strings.ToLower(strings.TrimSpace(action))
	if normAction == "" {
		normAction = "write"
	}

	cleanTarget := ResolveCanonicalPath(targetPath, workspaceRoot)
	if cleanTarget == "" {
		cleanTarget = filepath.Clean(targetPath)
	}

	// 0. Human-activated developer override: the operator has explicitly opened a time-boxed
	// window, so cross-folder step-up is treated as pre-approved. Credential stores are never
	// covered; those stay hard-denied by Cedar Rule 3 and the hook invariants.
	if DevOverrideActive != nil && DevOverrideActive() && !isCredentialStorePath(cleanTarget) && !isOverrideExcludedPath(cleanTarget) {
		return true, "dev-override"
	}

	holds := func(p PathPermission, scope string) bool {
		return p.Live() && IsPathCovered(p.Path, cleanTarget) && actionMatches(p.Actions, normAction) &&
			StatementApproved(p.Approval, PermissionStatement(p, scope, workspaceRoot))
	}

	// 1. Check Session Scope
	if sessionID != "" {
		sessionFile := GetSessionPermissionsPath(workspaceRoot, sessionID)
		for _, p := range readPermissionsFile(sessionFile) {
			if holds(p, "session") {
				return true, "session"
			}
		}
		// Also check default session approvals if specific session ID did not match
		if sessionID != "default" {
			defaultFile := GetSessionPermissionsPath(workspaceRoot, "default")
			for _, p := range readPermissionsFile(defaultFile) {
				if holds(p, "session") {
					return true, "session"
				}
			}
		}
	}

	// 2. Check Project Scope
	projectFile := GetProjectPermissionsPath(workspaceRoot)
	for _, p := range readPermissionsFile(projectFile) {
		if holds(p, "project") {
			return true, "project"
		}
	}

	// 3. Check Global Scope
	globalFile := GetGlobalPermissionsPath()
	for _, p := range readPermissionsFile(globalFile) {
		if holds(p, "global") {
			return true, "global"
		}
	}

	return false, ""
}

func actionMatches(actions []string, requested string) bool {
	if len(actions) == 0 {
		return true
	}
	for _, a := range actions {
		lower := strings.ToLower(strings.TrimSpace(a))
		if lower == "all" || lower == "*" || lower == requested {
			return true
		}
		// A folder the human chose to trust for any mutation is also readable: reading is strictly
		// less powerful than writing or deleting there (BAP-933).
		if requested == "read" && (lower == "write" || lower == "delete" || lower == "modify") {
			return true
		}
		if (requested == "write" || requested == "delete") && lower == "modify" {
			return true
		}
	}
	return false
}

// GrantPermission records authorization for a target path under the specified scope.
// Scope: "session", "project", or "global". A session grant lasts 24 hours, the others one month.
func GrantPermission(workspaceRoot, sessionID, targetPath, scope string, actions []string) error {
	return GrantPermissionFor(workspaceRoot, sessionID, targetPath, scope, actions, 1)
}

// GrantPermissionFor is GrantPermission for 1, 3, 6, 9 or 12 months; a session grant ignores months.
func GrantPermissionFor(workspaceRoot, sessionID, targetPath, scope string, actions []string, months int) error {
	perm, err := PlanPermission(workspaceRoot, sessionID, targetPath, scope, actions, months)
	if err != nil {
		return err
	}
	return SavePermission(workspaceRoot, perm)
}

// PlanPermission checks a grant and returns what would be saved, so that a person can be shown it.
func PlanPermission(workspaceRoot, sessionID, targetPath, scope string, actions []string, months int) (PathPermission, error) {
	var none PathPermission
	if !slices.Contains([]int{1, 3, 6, 9, 12}, months) {
		return none, fmt.Errorf("a permission lasts 1, 3, 6, 9 or 12 months, not %d", months)
	}
	if targetPath == "" {
		return none, fmt.Errorf("target path cannot be empty")
	}
	switch strings.ToLower(scope) {
	case "session", "project", "global":
	default:
		return none, fmt.Errorf("invalid permission scope %q (must be 'session', 'project', or 'global')", scope)
	}
	cleanPath := ResolveCanonicalPath(targetPath, workspaceRoot)
	if cleanPath == "" {
		var err error
		cleanPath, err = filepath.Abs(targetPath)
		if err != nil {
			cleanPath = filepath.Clean(targetPath)
		}
	}
	if err := ValidateTrustTarget(cleanPath); err != nil {
		return none, err
	}

	if len(actions) == 0 {
		actions = []string{"write", "delete"}
	}

	now := time.Now().UTC()
	until := now.AddDate(0, months, 0)
	if strings.EqualFold(scope, "session") {
		until = now.Add(sessionTrust)
	}
	return PathPermission{
		Until:     until,
		Path:      cleanPath,
		Actions:   actions,
		Scope:     scope,
		GrantedAt: now,
		GrantedBy: "user_override",
		SessionID: sessionID,
	}, nil
}

// SavePermission records a planned permission. In passkey mode it must carry the person's record.
func SavePermission(workspaceRoot string, perm PathPermission) error {
	if !StatementApproved(perm.Approval, PermissionStatement(perm, perm.Scope, workspaceRoot)) {
		return ErrPasskeyRequired
	}
	var filePath string
	switch strings.ToLower(perm.Scope) {
	case "session":
		filePath = GetSessionPermissionsPath(workspaceRoot, perm.SessionID)
	case "project":
		filePath = GetProjectPermissionsPath(workspaceRoot)
	case "global":
		filePath = GetGlobalPermissionsPath()
	default:
		return fmt.Errorf("invalid permission scope %q (must be 'session', 'project', or 'global')", perm.Scope)
	}

	existing := readPermissionsFile(filePath)
	updated := false
	for i, p := range existing {
		if strings.EqualFold(filepath.Clean(p.Path), perm.Path) {
			existing[i] = perm
			updated = true
			break
		}
	}
	if !updated {
		existing = append(existing, perm)
	}

	return writePermissionsFile(filePath, existing)
}

// RevokePermission removes authorization for targetPath from the specified scope.
func RevokePermission(workspaceRoot, sessionID, targetPath, scope string) error {
	cleanPath := ResolveCanonicalPath(targetPath, workspaceRoot)
	if cleanPath == "" {
		var err error
		cleanPath, err = filepath.Abs(targetPath)
		if err != nil {
			cleanPath = filepath.Clean(targetPath)
		}
	}

	var filePath string
	switch strings.ToLower(scope) {
	case "session":
		filePath = GetSessionPermissionsPath(workspaceRoot, sessionID)
	case "project":
		filePath = GetProjectPermissionsPath(workspaceRoot)
	case "global":
		filePath = GetGlobalPermissionsPath()
	default:
		return fmt.Errorf("invalid permission scope %q (must be 'session', 'project', or 'global')", scope)
	}

	existing := readPermissionsFile(filePath)
	var filtered []PathPermission
	for _, p := range existing {
		if !strings.EqualFold(filepath.Clean(p.Path), cleanPath) {
			filtered = append(filtered, p)
		}
	}

	return writePermissionsFile(filePath, filtered)
}

// ListAllPermissions returns all granted cross-folder permissions across Session, Project, and Global scopes.
func ListAllPermissions(workspaceRoot, sessionID string) []PathPermission {
	var all []PathPermission

	if sessionID != "" {
		for _, p := range readPermissionsFile(GetSessionPermissionsPath(workspaceRoot, sessionID)) {
			p.Scope = "session"
			all = append(all, p)
		}
	}
	for _, p := range readPermissionsFile(GetProjectPermissionsPath(workspaceRoot)) {
		p.Scope = "project"
		all = append(all, p)
	}
	for _, p := range readPermissionsFile(GetGlobalPermissionsPath()) {
		p.Scope = "global"
		all = append(all, p)
	}

	return all
}
