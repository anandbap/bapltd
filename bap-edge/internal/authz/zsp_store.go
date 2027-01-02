package authz

import (
	"bap-edge/internal/trustdomain"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/httptransport"
	"bap-edge/internal/identity"
	"bap-edge/internal/passkey"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
)

// persistedPrincipal holds public identity only; see deriveAgentKeypair for the private key.
type persistedPrincipal struct {
	SVID types.CryptographicAgentSVID `json:"svid"`
}

// ZSPStatusReport captures the cryptographic principal, zero-standing-privilege posture,
// and active/burned grants for a session (BAP-915, BAP-916, BAP-917, BAP-918).
type ZSPStatusReport struct {
	SessionID          string                        `json:"session_id"`
	Principal          *types.CryptographicAgentSVID `json:"principal,omitempty"`
	StandingPrivileges string                        `json:"standing_privileges"`
	ActiveGrants       []types.TaskGrant             `json:"active_grants"`
	BurnedOrExpired    []types.TaskGrant             `json:"burned_or_expired_grants,omitempty"`
	RecentLineage      []types.AuditLineageProof     `json:"recent_lineage,omitempty"`
}

var unsafeSessionChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeZSPKey(s string) string {
	clean := unsafeSessionChars.ReplaceAllString(strings.TrimSpace(s), "_")
	if clean == "" {
		return "default-session"
	}
	return clean
}

// ResolveZSPDir returns the canonical directory used for persistent ZSP state.
// Precedence: BAP_ZSP_DIR -> state.Dir()/zsp.
func ResolveZSPDir() string {
	if env := strings.TrimSpace(os.Getenv("BAP_ZSP_DIR")); env != "" {
		return filepath.Clean(env)
	}
	return filepath.Join(state.Dir(), "zsp")
}

// IsZSPEnforced returns true unless ZSP has been explicitly disabled for isolated legacy testing.
func IsZSPEnforced() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_ZSP")))
	if v == "0" || v == "false" || v == "off" || v == "disabled" {
		return false
	}
	return true
}

// HasUnquotedControlOperator returns true when cmd contains shell chaining/redirection
// operators outside single or double quotes, subshell markers, newlines, or unclosed quotes.
func HasUnquotedControlOperator(cmd string) bool {
	if strings.ContainsAny(cmd, "\r\n`") || strings.Contains(cmd, "$(") {
		return true
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			switch ch {
			case ';', '|', '&', '>', '<':
				return true
			}
		}
	}
	return inSingle || inDouble
}

// plainArguments reports that no shell could expand or run anything in the command. Filing an access
// request carries free text past the broker, so it may hold no variables, escapes or subexpressions.
func plainArguments(command string) bool {
	if strings.ContainsAny(command, "$%`\\\r\n“”„‘’‚‛") {
		return false
	}
	var quote rune
	for _, ch := range command {
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case strings.ContainsRune("(){}@;|&<>", ch):
			return false
		}
	}
	return quote == 0
}

func isBAPControlExecutable(token string) bool {
	execBase := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.Trim(token, `"'`), `\`, "/")))
	switch execBase {
	case "bapedge", "bapedge.exe", "bap", "bap.exe", "ltd-agent", "ltd-agent.exe":
		return true
	default:
		return false
	}
}

// StripLeadingPowerShellCallOperator removes a leading PowerShell `&` call
// operator only when it invokes a BAP executable (e.g. `& "C:\Program Files\BAP\bapedge.exe" ...`),
// preserving any remaining shell text so downstream chaining checks still inspect it.
func StripLeadingPowerShellCallOperator(fullCommand string) (string, bool) {
	trimmed := strings.TrimSpace(fullCommand)
	if len(trimmed) < 2 || trimmed[0] != '&' || (trimmed[1] != ' ' && trimmed[1] != '\t') {
		return trimmed, false
	}
	rest := strings.TrimSpace(trimmed[1:])
	if rest == "" {
		return trimmed, false
	}
	tokens := tokenizeCommand(rest)
	if len(tokens) == 0 {
		return trimmed, false
	}
	if isBAPControlExecutable(tokens[0]) {
		return rest, true
	}
	return trimmed, false
}

// IsZSPControlCommand returns true if fullCommand is a single atomic BAP ZSP/status/why
// control-channel invocation without shell chaining or redirections.
// Agents start with 0 standing privileges and must be able to invoke the ZSP PEP directly
// to submit a signed 4-tuple TaskAuthorizationEnvelope or inspect their status.
func IsZSPControlCommand(fullCommand string) bool {
	trimmed, _ := StripLeadingPowerShellCallOperator(fullCommand)
	if trimmed == "" || HasUnquotedControlOperator(trimmed) {
		return false
	}
	pipe, err := ParseAST(trimmed)
	if err != nil || pipe == nil || len(pipe.Nodes) != 1 || len(pipe.Nodes[0].SubCommands) > 0 || len(pipe.Nodes[0].Redirections) > 0 {
		return false
	}
	tokens := tokenizeCommand(trimmed)
	if len(tokens) < 2 {
		return false
	}
	if !isBAPControlExecutable(tokens[0]) {
		return false
	}
	sub := strings.ToLower(strings.Trim(tokens[1], "\"'"))
	switch sub {
	case "access":
		return len(tokens) >= 3 && tokens[2] == "request" && plainArguments(trimmed)
	case "zsp", "status", "why", "version":
		return true
	case "policy":
		return IsReadOnlyPolicyControl(tokens)
	default:
		return false
	}
}

// IsReadOnlyPolicyControl reports whether tokens (starting at the bapedge executable) are
// `bapedge policy show|test ...`: the read-only view of the permission policy. Changing policy
// (set, preset, reset, suggest) belongs to the control plane and is never admitted here, so an agent
// can read and explain the policy in force but cannot change it.
func IsReadOnlyPolicyControl(tokens []string) bool {
	if len(tokens) < 2 || strings.ToLower(strings.Trim(tokens[1], "\"'")) != "policy" {
		return false
	}
	if len(tokens) == 2 {
		return true // bare `bapedge policy` defaults to `show`
	}
	switch strings.ToLower(strings.Trim(tokens[2], "\"'")) {
	case "show", "list", "status", "test", "explain", "what-if", "--json", "-json":
		return true
	default:
		return false
	}
}

var (
	zspProcessMu    sync.Mutex
	zspSessionLocks = make(map[string]*sync.Mutex)
)

func sessionLockMutex(zspDir, key string) *sync.Mutex {
	mapKey := filepath.Clean(zspDir) + "|" + sanitizeZSPKey(key)
	zspProcessMu.Lock()
	defer zspProcessMu.Unlock()
	mu, ok := zspSessionLocks[mapKey]
	if !ok {
		mu = &sync.Mutex{}
		zspSessionLocks[mapKey] = mu
	}
	return mu
}

// withZSPStoreLock serializes access to ZSP state across both in-process goroutines
// and concurrent OS processes (e.g., parallel tool executions calling bapedge exec).
func withZSPStoreLock(zspDir, lockKey string, fn func() error) error {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	mu := sessionLockMutex(zspDir, lockKey)
	mu.Lock()
	defer mu.Unlock()

	locksDir := filepath.Join(zspDir, "locks")
	if err := os.MkdirAll(locksDir, 0700); err != nil {
		return err
	}
	// The lock is the operating system's, held on the open file: it goes away with the process that
	// holds it, and nobody else can take it over. The file itself is never removed.
	lockPath := filepath.Join(locksDir, sanitizeZSPKey(lockKey)+".flock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lockFile.Close() // closing releases the lock
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		err := tryLockFile(lockFile)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for ZSP store lock %s: %w", lockPath, err)
		}
	}

	return fn()
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(targetPath)+".*.tmp")
	if err != nil {
		return os.WriteFile(targetPath, data, perm)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ValidateZSPActionName verifies that a ZSP action uses non-empty canonical token syntax
// without whitespace (for example "git:status", "fs:read", or "exec").
func ValidateZSPActionName(action string) error {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return fmt.Errorf("%w: empty action name", ErrInvalidEnvelope)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		parts := strings.Fields(trimmed)
		suggestion := strings.ToLower(strings.Join(parts, ":"))
		return fmt.Errorf(
			"%w: invalid action %q (contains whitespace); use canonical colon notation without spaces (e.g. %q)",
			ErrInvalidEnvelope, trimmed, suggestion,
		)
	}
	if strings.HasPrefix(trimmed, ":") || strings.HasSuffix(trimmed, ":") || strings.Contains(trimmed, "::") {
		return fmt.Errorf(
			"%w: malformed canonical action %q; expected non-empty segments like \"git:status\"",
			ErrInvalidEnvelope, trimmed,
		)
	}
	return nil
}

func loadOrCreatePEPSecret(zspDir string) (string, error) {
	if err := os.MkdirAll(zspDir, 0700); err != nil {
		return "", err
	}
	keyPath := filepath.Join(zspDir, "pepper.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		secret := strings.TrimSpace(string(data))
		if len(secret) >= 32 {
			return secret, nil
		}
	}
	var out string
	err := withZSPStoreLock(zspDir, "__pep__", func() error {
		if data, err := os.ReadFile(keyPath); err == nil {
			secret := strings.TrimSpace(string(data))
			if len(secret) >= 32 {
				out = secret
				return nil
			}
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		out = hex.EncodeToString(buf)
		return writeFileAtomic(keyPath, []byte(out+"\n"), 0600)
	})
	return out, err
}

func resolveWorkstationOwner() (workstationID, ownerEmail, oidcSub string) {
	host, _ := os.Hostname()
	if host == "" {
		host = "local-host"
	}
	user := os.Getenv("USERNAME")
	if user == "" {
		user = os.Getenv("USER")
	}
	if user == "" {
		user = "developer"
	}
	h := sha256.Sum256([]byte(host + ":" + user))
	workstationID = fmt.Sprintf("wkstn-%s-%s", hex.EncodeToString(h[:4]), user)
	ownerEmail = fmt.Sprintf("%s@%s.local", user, strings.ToLower(host))
	oidcSub = "local-workstation:" + user

	var candidates []string
	if envCred := os.Getenv("BAP_CREDENTIALS"); envCred != "" {
		candidates = append(candidates, envCred)
	}
	if ws := GetWorkspaceRoot(); ws != "" {
		candidates = append(candidates,
			filepath.Join(ws, ".bapstate", "credentials.json"),
			filepath.Join(ws, ".bap", "credentials.json"),
		)
	}
	if home, err := state.ProfileHome(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".bapstate", "credentials.json"),
			filepath.Join(home, ".bap", "credentials.json"),
		)
	}
	for _, cp := range candidates {
		data, err := os.ReadFile(cp)
		if err != nil {
			continue
		}
		var creds struct {
			UserEmail string `json:"user_email"`
			Email     string `json:"email"`
			UserID    string `json:"user_id"`
			OIDCSub   string `json:"oidc_sub"`
			Subject   string `json:"sub"`
		}
		if json.Unmarshal(data, &creds) == nil {
			if creds.UserEmail != "" {
				ownerEmail = creds.UserEmail
			} else if creds.Email != "" {
				ownerEmail = creds.Email
			} else if creds.UserID != "" {
				ownerEmail = creds.UserID
			}
			if creds.OIDCSub != "" {
				oidcSub = creds.OIDCSub
			} else if creds.Subject != "" {
				oidcSub = creds.Subject
			}
			break
		}
	}
	return workstationID, ownerEmail, oidcSub
}

// EnsureSessionPrincipal loads or mints a persisted cryptographic Ed25519 Agent SVID
// anchored to the workstation human owner. Calling this initializes the session with 0 grants.
func EnsureSessionPrincipal(zspDir, sessionID, clientType string) (*types.CryptographicAgentSVID, *identity.AgentKeypair, *identity.WorkstationIdentityMinter, string, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	if sessionID == "" {
		sessionID = "default-session"
	}
	if clientType == "" {
		clientType = "claude-code"
	}

	pepSecret, err := loadOrCreatePEPSecret(zspDir)
	if err != nil {
		return nil, nil, nil, "", err
	}
	minter, err := identity.NewWorkstationIdentityMinter(pepSecret, trustdomain.Domain())
	if err != nil {
		return nil, nil, nil, "", err
	}

	principalsDir := filepath.Join(zspDir, "principals")
	if err := os.MkdirAll(principalsDir, 0700); err != nil {
		return nil, nil, nil, "", err
	}
	pPath := filepath.Join(principalsDir, sanitizeZSPKey(sessionID)+".json")
	loadExistingPrincipal := func() (*types.CryptographicAgentSVID, *identity.AgentKeypair, bool) {
		data, readErr := os.ReadFile(pPath)
		if readErr != nil {
			return nil, nil, false
		}
		var pp persistedPrincipal
		if json.Unmarshal(data, &pp) != nil || pp.SVID.SessionID != sessionID || minter.VerifyAgentSVID(&pp.SVID) != nil {
			return nil, nil, false
		}
		kp := deriveAgentKeypair(pepSecret, pp.SVID.SessionID)
		if pp.SVID.PublicKeyHex != kp.PublicKeyHex() || holdsPrivateKey(data) {
			minter.RebindKey(&pp.SVID, kp)
			_ = writePrincipal(pPath, pp)
		}
		return &pp.SVID, kp, true
	}
	if svid, kp, ok := loadExistingPrincipal(); ok {
		return svid, kp, minter, pepSecret, nil
	}

	var (
		svid *types.CryptographicAgentSVID
		kp   *identity.AgentKeypair
	)
	lockErr := withZSPStoreLock(zspDir, "principal-"+sessionID, func() error {
		if existingSVID, existingKP, ok := loadExistingPrincipal(); ok {
			svid = existingSVID
			kp = existingKP
			return nil
		}
		scrubPrincipalKeys(principalsDir)
		genKP := deriveAgentKeypair(pepSecret, sessionID)
		workstationID, ownerEmail, oidcSub := resolveWorkstationOwner()
		minted, mintErr := minter.MintAgentSVID(genKP, ownerEmail, oidcSub, workstationID, sessionID, clientType, 8*time.Hour)
		if mintErr != nil {
			return mintErr
		}
		_ = writePrincipal(pPath, persistedPrincipal{SVID: *minted})
		svid = minted
		kp = genKP
		return nil
	})
	if lockErr != nil {
		return nil, nil, nil, "", lockErr
	}
	return svid, kp, minter, pepSecret, nil
}

// SubmitTaskEnvelope constructs, cryptographically signs, evaluates via ZSPEngine,
// and persists a least-privilege ephemeral TaskGrant for sessionID (BAP-916 & BAP-917).
func SubmitTaskEnvelope(
	zspDir, sessionID, clientType, mission, goal, promptText string,
	actions, resources []string,
	authorizedBy string,
	maxUses int,
	ttl time.Duration,
) (*types.TaskGrant, *types.TaskAuthorizationEnvelope, error) {
	return SubmitTaskEnvelopeWithDelegation(
		zspDir, sessionID, clientType, mission, goal, promptText,
		actions, resources, authorizedBy, "human_interactive_prompt", maxUses, ttl,
	)
}

// SubmitTaskEnvelopeWithRecord is an out-of-band approval that carries the person's passkey record.
func SubmitTaskEnvelopeWithRecord(zspDir, sessionID, clientType, mission, goal, promptText string, actions, resources []string,
	authorizedBy string, approval passkey.Record, maxUses int, ttl time.Duration, requestingSessionIDOpt ...string,
) (*types.TaskGrant, *types.TaskAuthorizationEnvelope, error) {
	return submitTaskEnvelopeBound(zspDir, sessionID, clientType, mission, goal, promptText, actions, resources, authorizedBy,
		"human_interactive_oob", maxUses, ttl, &types.TaskGrant{Approval: &approval}, requestingSessionIDOpt...)
}

// SubmitTaskEnvelopeWithDelegation creates, signs, evaluates, and persists a 4-Tuple Task Authorization
// Envelope with an explicit delegation type (e.g. "human_interactive_oob" for out-of-band HITL approval).
func SubmitTaskEnvelopeWithDelegation(
	zspDir, sessionID, clientType, mission, goal, promptText string,
	actions, resources []string,
	authorizedBy, delegationType string,
	maxUses int,
	ttl time.Duration,
	requestingSessionIDOpt ...string,
) (*types.TaskGrant, *types.TaskAuthorizationEnvelope, error) {
	return submitTaskEnvelopeBound(zspDir, sessionID, clientType, mission, goal, promptText, actions, resources, authorizedBy, delegationType, maxUses, ttl, nil, requestingSessionIDOpt...)
}

func submitTaskEnvelopeBound(
	zspDir, sessionID, clientType, mission, goal, promptText string,
	actions, resources []string, authorizedBy, delegationType string,
	maxUses int, ttl time.Duration, binding *types.TaskGrant,
	requestingSessionIDOpt ...string,
) (*types.TaskGrant, *types.TaskAuthorizationEnvelope, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	requestingSessionID := ""
	if len(requestingSessionIDOpt) > 0 {
		requestingSessionID = strings.TrimSpace(requestingSessionIDOpt[0])
	}
	if requestingSessionID == "" {
		requestingSessionID = sessionID
	}
	var linkedSessions []string
	if len(requestingSessionIDOpt) > 1 {
		for _, s := range requestingSessionIDOpt[1:] {
			if trimmed := strings.TrimSpace(s); trimmed != "" && !containsExact(linkedSessions, trimmed) {
				linkedSessions = append(linkedSessions, trimmed)
			}
		}
	}
	if requestingSessionID != "" && requestingSessionID != sessionID && !containsExact(linkedSessions, requestingSessionID) {
		linkedSessions = append(linkedSessions, requestingSessionID)
	}
	if sessionID != "" && !containsExact(linkedSessions, sessionID) {
		linkedSessions = append(linkedSessions, sessionID)
	}

	svid, kp, minter, pepSecret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return nil, nil, err
	}
	if len(actions) == 0 {
		return nil, nil, fmt.Errorf("%w: permission ask requires at least one action", ErrInvalidEnvelope)
	}
	for _, act := range actions {
		if valErr := ValidateZSPActionName(act); valErr != nil {
			return nil, nil, valErr
		}
	}
	if len(resources) == 0 {
		resources = []string{"workspace://current"}
	}
	if mission == "" {
		mission = "TASK_EXECUTION"
	}
	if goal == "" {
		goal = "Declared agent task"
	}
	if promptText == "" {
		promptText = goal
	}

	promptDigest := sha256.Sum256([]byte(promptText))
	if strings.TrimSpace(delegationType) == "" {
		delegationType = "human_interactive_prompt"
	}
	deleg := types.DelegationIdentity{
		DelegationType: delegationType,
		ApproverEmail:  svid.HumanOwner,
	}
	if authorizedBy != "" {
		deleg.ApproverEmail = authorizedBy
	}
	intent := types.TaskIntent{
		PrimaryMission: strings.ToUpper(strings.TrimSpace(mission)),
		DeclaredGoal:   goal,
		PromptHash:     hex.EncodeToString(promptDigest[:]),
	}
	perms := types.PermissionAsk{
		Actions:   actions,
		Resources: resources,
	}

	b := make([]byte, 4)
	_, _ = rand.Read(b)
	envID := fmt.Sprintf("env-%s-%s", time.Now().UTC().Format("150405"), hex.EncodeToString(b))
	envHash := identity.ComputeEnvelopeHash(*svid, deleg, intent, perms)
	hashBytes, err := hex.DecodeString(envHash)
	if err != nil {
		return nil, nil, err
	}
	sig := hex.EncodeToString(kp.Sign(hashBytes))

	env := &types.TaskAuthorizationEnvelope{
		EnvelopeID:          envID,
		Identity:            *svid,
		AuthorizedBy:        deleg,
		Intent:              intent,
		PermissionAsk:       perms,
		RequestingSessionID: requestingSessionID,
		LinkedSessionIDs:    linkedSessions,
		EnvelopeHash:        envHash,
		AgentSignature:      sig,
		Timestamp:           time.Now().UTC(),
	}

	pol, polErr := LoadPermissionPolicy(zspDir, pepSecret)
	if polErr != nil {
		return nil, env, polErr
	}
	engine := NewZSPEngine(minter, pepSecret)
	engine.SetPermissionPolicy(pol)
	if delegationType == DelegationRememberedRule && binding != nil {
		// Matched again here, so that naming the delegation type alone authorizes nothing.
		engine.rememberedRule = matchRule(zspDir, sessionID, clientType, promptText, binding.WorkspaceRoot, binding.Shell)
		if engine.rememberedRule == nil && len(actions) == 1 && strings.HasPrefix(promptText, "tool:") {
			engine.rememberedRule = matchToolRule(zspDir, sessionID, actions[0], binding.WorkspaceRoot)
		}
	}
	if delegationType == DelegationFileRule && binding != nil && len(resources) == 1 {
		engine.rememberedRule = matchFileRule(zspDir, sessionID, resources[0], binding.WorkspaceRoot)
	}
	grant, err := engine.AuthorizeTaskEnvelope(env, maxUses, ttl)
	if err != nil {
		return nil, env, err
	}
	if binding != nil {
		grant.RuleID = binding.RuleID
		grant.Shell = binding.Shell
		grant.CommandHash, grant.WorkspaceRoot, grant.PolicyHash = binding.CommandHash, binding.WorkspaceRoot, binding.PolicyHash
		grant.Approval = binding.Approval
		grant.AuthoritySignature = engine.signGrant(grant)
	}

	if err := withZSPStoreLock(zspDir, "grants-"+sessionID, func() error {
		if n := countSessionGrants(zspDir, sessionID); n >= pol.Ceiling.MaxMintsPerSession {
			return fmt.Errorf("%w: %d permits already minted for session (cap %d)", ErrMintCapExceeded, n, pol.Ceiling.MaxMintsPerSession)
		}
		if err := saveSessionGrant(zspDir, sessionID, grant); err != nil {
			return err
		}
		for _, linkedID := range linkedSessions {
			if linkedID == "" || linkedID == sessionID {
				continue
			}
			recipient, _, _, _, err := EnsureSessionPrincipal(zspDir, linkedID, clientType)
			if err != nil {
				return err
			}
			child := *grant
			child.ParentSessionID, child.ParentGrantID = sessionID, grant.GrantID
			child.SessionID, child.PrincipalSVID = linkedID, recipient.Subject
			child.LinkedSessionIDs = nil
			child.ExpiresAt = grant.ExpiresAt.Add(-time.Nanosecond)
			if err := engine.savePermit(zspDir, &child); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, env, err
	}
	return grant, env, nil
}

func grantsDirForSession(zspDir, sessionID string) string {
	return filepath.Join(zspDir, "grants", sanitizeZSPKey(sessionID))
}

func saveSessionGrant(zspDir, sessionID string, g *types.TaskGrant) error {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	dir := grantsDirForSession(zspDir, sessionID)
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, sanitizeZSPKey(g.GrantID)+".json"), data, 0600)
}

func loadSessionGrants(zspDir, sessionID string, engine *ZSPEngine) ([]*types.TaskGrant, error) {
	dir := grantsDirForSession(zspDir, sessionID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var loaded []*types.TaskGrant
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var g types.TaskGrant
		if err := json.Unmarshal(data, &g); err != nil {
			continue
		}
		if engine != nil {
			if err := engine.LoadGrant(&g); err != nil {
				continue
			}
		}
		loaded = append(loaded, &g)
	}
	sort.Slice(loaded, func(i, j int) bool {
		return loaded[i].IssuedAt.After(loaded[j].IssuedAt)
	})
	return loaded, nil
}

func appendZSPProof(zspDir string, proof *types.AuditLineageProof) {
	if proof == nil {
		return
	}
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	line, err := json.Marshal(proof)
	if err != nil {
		return
	}
	_ = withZSPStoreLock(zspDir, "lineage", func() error {
		if mkErr := os.MkdirAll(zspDir, 0700); mkErr != nil {
			return mkErr
		}
		f, openErr := os.OpenFile(filepath.Join(zspDir, "lineage.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if openErr != nil {
			return openErr
		}
		defer f.Close()
		_, writeErr := f.Write(append(line, '\n'))
		return writeErr
	})
}

// ZSPActionCheck represents a normalized ZSP action/resource check for a command node or native tool.
type ZSPActionCheck struct {
	Action            string
	CanonicalResource string
	EscapesWorkspace  bool
}

// A stale grant must not hide why a live grant cannot authorize this call.
// Otherwise an action/resource mismatch is reported as "already burned" and
// agents repeatedly request the same unusable permission.
func preferredGrantDenial(current, candidate error) error {
	if current == nil {
		return candidate
	}
	lifecycle := func(err error) bool { return errors.Is(err, ErrGrantExpired) || errors.Is(err, ErrGrantBurned) }
	if lifecycle(current) && !lifecycle(candidate) {
		return candidate
	}
	return current
}

func effectiveZSPResource(canonicalResource, workspaceRoot string, escapesWorkspace bool) string {
	effectiveResource := canonicalResource
	if escapesWorkspace {
		if effectiveResource == "" || strings.HasPrefix(effectiveResource, "workspace://") || effectiveResource == "repo:local" {
			return "outside-workspace://unescaped"
		}
		return effectiveResource
	}
	if workspaceRoot != "" && !strings.HasPrefix(effectiveResource, "system://") && !strings.HasPrefix(effectiveResource, "http") &&
		!strings.HasPrefix(effectiveResource, repoFileScheme) {
		// In-workspace targets (repo:local, dir://..., file://...) map cleanly to workspace://current
		// when no escape occurred.
		return "workspace://current"
	}
	if effectiveResource == "" {
		return "workspace://current"
	}
	return effectiveResource
}

// trustActionForZSP maps a canonical ZSP action to the trust-store action it needs (read | write | delete).
func trustActionForZSP(action string) string {
	a := strings.ToLower(action)
	switch {
	case strings.Contains(a, "delete") || strings.Contains(a, "drop"):
		return "delete"
	case strings.Contains(a, "write") || strings.Contains(a, "edit") || strings.Contains(a, "mutate") || strings.Contains(a, "commit"):
		return "write"
	}
	return "read"
}

// isProtectedCredentialPath is true for paths a trust entry must never open to an agent.
func isProtectedCredentialPath(p string) bool {
	norm := "/" + strings.ToLower(strings.Trim(strings.ReplaceAll(filepath.ToSlash(p), "\\", "/"), "/"))
	base := norm[strings.LastIndex(norm, "/")+1:]
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == "id_rsa" || base == "id_ed25519" || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") {
		return true
	}
	return strings.Contains(norm, "/.ssh/") || strings.Contains(norm, "/.aws/") || strings.HasSuffix(norm, "/.ssh") || strings.HasSuffix(norm, "/.aws")
}

// resolveZSPCheckResource returns the resource a grant must cover for one check. A target outside the
// workspace that the human explicitly trusted (`bap trust <path>`, session/project/global scope) for
// the needed access counts as inside the boundary, so a trusted folder is readable and, per its trust
// actions, writable, under a normal grant. Credential paths are never extended (BAP-933).
func resolveZSPCheckResource(chk ZSPActionCheck, workspaceRoot, sessionID string) string {
	res := effectiveZSPResource(chk.CanonicalResource, workspaceRoot, chk.EscapesWorkspace)
	if !chk.EscapesWorkspace {
		return res
	}
	var raw string
	switch {
	case strings.HasPrefix(res, "file://"):
		raw = strings.TrimPrefix(res, "file://")
	case strings.HasPrefix(res, "dir://"):
		raw = strings.TrimPrefix(res, "dir://")
	default:
		return res
	}
	target := filepath.FromSlash(raw)
	if target == "" || isProtectedCredentialPath(target) || IsFilesystemRootTarget(target) {
		return res
	}
	if ok, _ := IsTargetAuthorized(workspaceRoot, sessionID, target, trustActionForZSP(chk.Action)); ok {
		return "workspace://current"
	}
	return res
}

func isInWorkspaceNavBuiltin(execName string) bool {
	switch strings.ToLower(strings.Trim(execName, "\"'")) {
	case "cd", "chdir", "pushd", "popd", "set-location", "sl":
		return true
	default:
		return false
	}
}

func collectAtomicZSPNodes(nodes []*ASTNode) []*ASTNode {
	var out []*ASTNode
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if len(n.Args) > 0 {
			out = append(out, n)
		}
		if len(n.SubCommands) > 0 {
			out = append(out, collectAtomicZSPNodes(n.SubCommands)...)
		}
	}
	return out
}

// ResolveZSPCommandChecks decomposes a shell command (including chained statements and subcommands)
// or native tool call into every ZSP action/resource check that must be authorized.
// The optional shell is the one that will run the command; it decides whether a variable in program
// position runs.
func ResolveZSPCommandChecks(fullCommand, executable, args, toolName, targetPath, workspaceRoot string, shell ...string) []ZSPActionCheck {
	checks := programChecks(fullCommand, executable, args, toolName, targetPath, workspaceRoot, shell...)
	if strings.TrimSpace(fullCommand) == "" {
		return checks
	}
	// Redirects are already named by their own check; this adds the files a program's arguments change.
	seen := map[string]bool{}
	for _, c := range checks {
		seen[c.CanonicalResource] = true
	}
	if pipe, err := ParseAST(SanitizeCommandForAnalysis(fullCommand)); err == nil && pipe != nil {
		named := map[string]bool{}
		for _, node := range collectAtomicZSPNodes(pipe.Nodes) {
			for _, c := range SensitiveChecks(node.Args, workspaceRoot, workspaceRoot) {
				if !seen[c.CanonicalResource] {
					seen[c.CanonicalResource] = true
					checks = append(checks, c)
				}
			}
			for _, c := range restrictedToolChecks(node.Args, 0) {
				if !named[c.Action] {
					named[c.Action] = true
					checks = append(checks, c)
				}
			}
		}
	}
	return checks
}

func programChecks(fullCommand, executable, args, toolName, targetPath, workspaceRoot string, shell ...string) []ZSPActionCheck {
	if strings.TrimSpace(fullCommand) == "" && strings.TrimSpace(toolName) != "" {
		act, res, esc := ResolveZSPActionAndResource(fullCommand, executable, args, toolName, targetPath, workspaceRoot)
		return []ZSPActionCheck{{Action: act, CanonicalResource: res, EscapesWorkspace: esc}}
	}
	var writes []ZSPActionCheck
	if strings.TrimSpace(fullCommand) != "" {
		if pipe, err := ParseAST(SanitizeCommandForAnalysis(fullCommand)); err == nil && pipe != nil {
			atomicNodes := collectAtomicZSPNodes(pipe.Nodes)
			if len(atomicNodes) > 0 {
				var checks []ZSPActionCheck
				for _, node := range atomicNodes {
					nodeExec := node.Args[0]
					nodeArgs := strings.Join(node.Args[1:], " ")
					act, res, esc := ResolveZSPActionAndResource(node.FullCommand, nodeExec, nodeArgs, "", "", workspaceRoot)
					if len(node.Assignments) == 0 && !changesFolder(atomicNodes) && isProjectScript(node.Args, workspaceRoot) && HandoffEnabled() {
						act, res, esc = projectScriptAction, "repo:local", false
					}
					if len(atomicNodes) > 1 && !esc && isInWorkspaceNavBuiltin(nodeExec) {
						continue
					}
					checks = append(checks, ZSPActionCheck{
						Action:            act,
						CanonicalResource: res,
						EscapesWorkspace:  esc,
					})
					if runsVariableProgram(node, strings.Join(shell, "")) {
						checks = append(checks, ZSPActionCheck{Action: variableProgramAction, CanonicalResource: "system://local"})
					}
				}
				if len(checks) > 0 {
					return append(checks, redirectWriteChecks(pipe.Nodes, workspaceRoot)...)
				}
			}
			writes = redirectWriteChecks(pipe.Nodes, workspaceRoot)
		}
	}
	act, res, esc := ResolveZSPActionAndResource(fullCommand, executable, args, toolName, targetPath, workspaceRoot)
	return append([]ZSPActionCheck{{Action: act, CanonicalResource: res, EscapesWorkspace: esc}}, writes...)
}

// redirectWriteChecks returns a write for every redirect that writes a file, whatever program it is
// attached to: a permit to run `cat` is not a permit to fill a file with its output.
func redirectWriteChecks(nodes []*ASTNode, workspaceRoot string) []ZSPActionCheck {
	var checks []ZSPActionCheck
	for _, node := range nodes {
		if node == nil {
			continue
		}
		for _, r := range node.Redirections {
			// "2>&1" and ">&2" only join streams. A bare ">&" can name a file.
			if !strings.Contains(r.Operator, ">") || (strings.Contains(r.Operator, "&") && r.Operator != ">&") {
				continue
			}
			switch strings.ToLower(r.Target) {
			case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "nul", "$null":
				continue
			}
			target := r.Target
			if target == "" { // the file is named in a way the parser does not follow
				target = "."
			}
			act, res, esc := ResolveZSPActionAndResource("", "", "", "write", target, workspaceRoot)
			checks = append(checks, ZSPActionCheck{Action: act, CanonicalResource: res, EscapesWorkspace: esc})
		}
		checks = append(checks, redirectWriteChecks(node.SubCommands, workspaceRoot)...)
	}
	return checks
}

// SummarizeZSPActions formats a deduplicated comma-separated list of ZSP actions in order.
func SummarizeZSPActions(checks []ZSPActionCheck) string {
	seen := make(map[string]struct{}, len(checks))
	var actions []string
	for _, c := range checks {
		act := strings.TrimSpace(c.Action)
		if act == "" {
			continue
		}
		key := strings.ToLower(act)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		actions = append(actions, act)
	}
	return strings.Join(actions, ",")
}

// FormatZSPAgentSuggestion builds an actionable ZSP authorization hint telling the agent
// to ask the developer to run `bapedge zsp authorize`, which is a human-only command.
func FormatZSPAgentSuggestion(principal, sessionID, goal, actions string, checkCount int) string {
	maxUsesArg := ""
	if checkCount > 1 {
		maxUsesArg = fmt.Sprintf(" --max-uses %d", checkCount)
	}
	return fmt.Sprintf(
		"Agent principal %s has ZERO standing privileges. Do not issue a permit yourself: stop and ask the developer to run this in their own terminal, then retry: bapedge zsp authorize --session-id %q --mission TASK_EXECUTION --goal %q --actions %q --resources workspace://current%s",
		principal, sessionID, goal, actions, maxUsesArg,
	)
}

// VerifyOrConsumeSessionZSP enforces Zero Standing Privileges against persisted TaskGrants
// for sessionID. If consume is false (e.g. --decision-only), it verifies matching grant scope
// without decrementing RemainingUses; if true, it burns one use and persists an AuditLineageProof.
func VerifyOrConsumeSessionZSP(
	zspDir, sessionID, clientType, action, canonicalResource, fullCommand, workspaceRoot string,
	escapesWorkspace, consume bool,
	processAncestry []string,
) (*types.CryptographicAgentSVID, *types.TaskGrant, *types.AuditLineageProof, error) {
	return VerifyOrConsumeSessionZSPChecks(
		zspDir,
		sessionID,
		clientType,
		[]ZSPActionCheck{{
			Action:            action,
			CanonicalResource: canonicalResource,
			EscapesWorkspace:  escapesWorkspace,
		}},
		fullCommand,
		workspaceRoot,
		consume,
		processAncestry,
	)
}

// ErrSessionNotOwned means the caller named a session that a different running agent owns.
var ErrSessionNotOwned = errors.New("BAP POLICY DENIAL: session belongs to another running agent")

// SessionOwnership, when set by the command layer, is asked before a session's permissions are spent.
// A session id is only a name; the command layer answers from what the operating system reports
// about the caller's process tree. Nil means no check (library and test use).
var SessionOwnership func(sessionID string) error

// VerifyOrConsumeSessionZSPChecks enforces Zero Standing Privileges across every action/resource
// check resolved from an invocation. A single command execution burns one grant use only after
// every sub-action passes verification.
//
// A lone sensitive check is a file edit (a command always carries a check for its program too), so it
// may be permitted by the session's rule for that file.
func VerifyOrConsumeSessionZSPChecks(
	zspDir, sessionID, clientType string,
	checks []ZSPActionCheck,
	fullCommand, workspaceRoot string,
	consume bool,
	processAncestry []string,
	shell ...string,
) (*types.CryptographicAgentSVID, *types.TaskGrant, *types.AuditLineageProof, error) {
	svid, grant, proof, err := verifyGrantChecks(zspDir, sessionID, clientType, checks, fullCommand, workspaceRoot, consume, processAncestry, shell...)
	if err == nil || !consume || len(checks) != 1 || checks[0].Action != SensitiveWriteAction || errors.Is(err, ErrSessionNotOwned) {
		return svid, grant, proof, err
	}
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	resource := resolveZSPCheckResource(checks[0], workspaceRoot, sessionID)
	if mintErr := mintFilePermit(zspDir, sessionID, clientType, resource, fullCommand, workspaceRoot); mintErr != nil {
		if !errors.Is(mintErr, errNoFileRule) {
			err = fmt.Errorf("%w: %w", err, mintErr)
		}
		return svid, grant, proof, err
	}
	return verifyGrantChecks(zspDir, sessionID, clientType, checks, fullCommand, workspaceRoot, consume, processAncestry, shell...)
}

func verifyGrantChecks(
	zspDir, sessionID, clientType string,
	checks []ZSPActionCheck,
	fullCommand, workspaceRoot string,
	consume bool,
	processAncestry []string,
	shell ...string,
) (*types.CryptographicAgentSVID, *types.TaskGrant, *types.AuditLineageProof, error) {
	if consume && SessionOwnership != nil {
		if err := SessionOwnership(sessionID); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrSessionNotOwned, err)
		}
	}
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	svid, _, minter, pepSecret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return nil, nil, nil, err
	}

	engine := NewZSPEngine(minter, pepSecret)
	if len(checks) == 0 {
		checks = []ZSPActionCheck{{Action: "exec", CanonicalResource: "workspace://current"}}
	}

	var (
		matchedGrant  *types.TaskGrant
		consumedProof *types.AuditLineageProof
		firstErr      error
	)
	lockErr := withZSPStoreLock(zspDir, "grants-"+sessionID, func() error {
		grants, loadErr := loadSessionGrants(zspDir, sessionID, engine)
		if loadErr != nil {
			return loadErr
		}
		if len(grants) == 0 {
			firstErr = fmt.Errorf(
				"%w: agent principal %s has ZERO standing privileges (signed 4-tuple TaskAuthorizationEnvelope required)",
				ErrZeroStandingPrivilegeViolation, svid.Subject,
			)
			return nil
		}

		checkGrantCoversAll := func(g *types.TaskGrant) (*types.TaskGrant, error) {
			sessionMatches := isGrantSessionMatched(g, sessionID)
			if !sessionMatches || g.PrincipalSVID != svid.Subject {
				return nil, fmt.Errorf("%w: permit belongs to a different session or principal", ErrZeroStandingPrivilegeViolation)
			}
			var checked *types.TaskGrant
			var resolved []ZSPActionCheck
			for _, chk := range checks {
				res := resolveZSPCheckResource(chk, workspaceRoot, sessionID)
				cg, checkErr := engine.CheckTaskGrant(g.GrantID, chk.Action, res)
				if checkErr != nil {
					return nil, checkErr
				}
				checked = cg
				resolved = append(resolved, ZSPActionCheck{Action: chk.Action, CanonicalResource: res})
			}
			if on, _ := passkeyMode(); on {
				pol, err := LoadPermissionPolicy(zspDir, pepSecret)
				if err != nil {
					return nil, err
				}
				if err := checkPasskeyUse(zspDir, pol, checked, resolved, fullCommand, workspaceRoot, batchShell(shell), time.Now()); err != nil {
					return nil, err
				}
			}
			if g.CommandHash != "" {
				if g.Shell != "" && g.Shell != batchShell(shell) {
					return nil, fmt.Errorf("%w: shell differs from authorized batch", ErrActionNotGranted)
				}
				if g.CommandHash != batchCommandHash(fullCommand) || g.WorkspaceRoot != canonicalBatchWorkspace(workspaceRoot) {
					return nil, fmt.Errorf("%w: command or workspace differs from authorized batch", ErrActionNotGranted)
				}
				policy, err := LoadPermissionPolicy(zspDir, pepSecret)
				if err != nil {
					return nil, err
				}
				if g.PolicyHash != batchPolicyHash(policy) {
					return nil, fmt.Errorf("%w: batch permit policy has changed", ErrActionNotGranted)
				}
			}
			return checked, nil
		}

		// Reload both signed states while holding the family's spend lock.
		tryGrant := func(candidate *types.TaskGrant) bool {
			g, err := engine.readPermit(zspDir, sessionID, candidate.GrantID)
			if err != nil || permitBudget(g) != permitBudget(candidate) {
				firstErr = ErrZeroStandingPrivilegeViolation
				if err != nil {
					firstErr = err
				}
				return false
			}
			parent, err := engine.permitParent(zspDir, g)
			if err != nil || engine.LoadGrant(g) != nil {
				firstErr = ErrZeroStandingPrivilegeViolation
				return false
			}
			checked, checkErr := checkGrantCoversAll(g)
			if checkErr == nil {
				if !consume {
					matchedGrant = checked
					return true
				}
				primaryRes := resolveZSPCheckResource(checks[0], workspaceRoot, sessionID)
				proof, consumeErr := engine.ConsumeTaskGrant(g.GrantID, checks[0].Action, primaryRes, fullCommand, processAncestry, shell...)
				if consumeErr == nil {
					updated, _ := engine.GetGrant(g.GrantID)
					if updated != nil {
						updated.ConsumedCmd = fullCommand
						if proof != nil {
							updated.ReceiptID = proof.ProofID
						}
						if parent != nil {
							parent.RemainingUses--
							if parent.RemainingUses == 0 {
								parent.IsBurned, parent.BurnReason = true, "MaxUses Reached"
							}
							if err := engine.savePermit(zspDir, parent); err != nil {
								firstErr = err
								return false
							}
						}
						if persistErr := engine.savePermit(zspDir, updated); persistErr != nil {
							// An unrecorded consumption could be replayed: fail closed.
							if firstErr == nil {
								firstErr = fmt.Errorf("%w: could not record permit consumption: %v", ErrZeroStandingPrivilegeViolation, persistErr)
							}
							return false
						}
					}
					matchedGrant = updated
					consumedProof = proof
					return true
				}
				if errors.Is(consumeErr, ErrGrantExpired) {
					if updated, ok := engine.GetGrant(g.GrantID); ok {
						_ = engine.savePermit(zspDir, updated)
					}
				}
				if firstErr == nil {
					firstErr = consumeErr
				}
				return false
			}
			if errors.Is(checkErr, ErrGrantExpired) {
				if updated, ok := engine.GetGrant(g.GrantID); ok {
					updated.IsBurned = true
					updated.BurnReason = "TTL Expired"
					_ = engine.savePermit(zspDir, updated)
				}
			}
			firstErr = preferredGrantDenial(firstErr, checkErr)
			return false
		}

		for _, g := range grants {
			finished := false
			if spendErr := withZSPStoreLock(zspDir, "grantspend-"+permitBudget(g), func() error {
				finished = tryGrant(g)
				return nil
			}); spendErr != nil {
				if firstErr == nil {
					firstErr = spendErr
				}
				continue
			}
			if finished {
				return nil
			}
		}
		return nil
	})
	if lockErr != nil {
		return svid, nil, nil, lockErr
	}
	if matchedGrant != nil {
		if consumedProof != nil {
			appendZSPProof(zspDir, consumedProof)
		}
		return svid, matchedGrant, consumedProof, nil
	}
	if firstErr == nil {
		firstErr = ErrZeroStandingPrivilegeViolation
	}
	if errors.Is(firstErr, ErrZeroStandingPrivilegeViolation) && strings.Contains(firstErr.Error(), svid.Subject) {
		return svid, nil, nil, firstErr
	}
	return svid, nil, nil, fmt.Errorf("%w (principal %s)", firstErr, svid.Subject)
}

// ResolveZSPActionAndResource normalizes a CLI command or native tool invocation into a canonical
// ZSP action, canonical resource, and workspace-escape indicator.
func ResolveZSPActionAndResource(fullCommand, executable, args, toolName, targetPath, workspaceRoot string) (string, string, bool) {
	normTool := strings.ToLower(strings.TrimSpace(toolName))
	if fullCommand == "" && normTool != "" {
		if webFetchTools[normTool] && fetchableURL(targetPath) {
			return "http:get", targetPath, false
		}
		canonRes := "workspace://current"
		escapes := false
		if targetPath != "" {
			canon := ResolveCanonicalPath(targetPath, workspaceRoot)
			canonRes = "file://" + filepath.ToSlash(canon)
			if workspaceRoot != "" && IsPathOutsideWorkspaceCanonical(workspaceRoot, canon) {
				escapes = true
			}
			if IsFilesystemRootTarget(targetPath) || IsFilesystemRootTarget(canon) {
				escapes = true
			}
		}
		// A sensitive file is judged by the file, whatever the tool is called. Protected files keep
		// their own action so that they stay refused outright.
		if targetPath != "" && !isReadTool(normTool) && !nativeProtectedTarget(ResolveCanonicalPath(targetPath, workspaceRoot)) {
			if resource, sensitive, err := SensitiveFile(targetPath, workspaceRoot, workspaceRoot); err != nil {
				return SensitiveUnknownAction, resource, escapes
			} else if sensitive {
				return SensitiveWriteAction, resource, escapes
			}
		}
		switch normTool {
		case "write", "edit", "multi_edit", "multiedit", "notebookedit", "replace_file_content", "write_to_file":
			return "fs:file:write", canonRes, escapes
		case "read", "view", "view_file", "grep", "grep_search", "glob", "find_by_name", "ls", "list_dir", "listdirectory":
			return "fs:read", canonRes, escapes
		default:
			return "tool:" + normTool, canonRes, escapes
		}
	}

	decomp := Decompose(executable, fullCommand, args)
	action := decomp.CanonicalAction
	// Only a read may be renamed: after `-C log push`, the first word without a dash is a folder.
	if strings.EqualFold(executable, "git") && isLocalReadAction(action) {
		for _, tok := range strings.Fields(args) {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			sub := strings.ToLower(tok)
			switch sub {
			case "status", "log", "diff", "show", "branch":
				action = "git:" + sub
			}
			break
		}
	}
	if action == "" {
		action = strings.ToLower(executable)
	}
	res := decomp.CanonicalResource
	escapes := CheckCommandWorkspaceEscape(workspaceRoot, fullCommand) || HasFilesystemRootEscape(workspaceRoot, fullCommand)
	if !escapes && workspaceRoot != "" && decomp.TargetEntity != "" && decomp.TargetEntity != "local" && decomp.TargetEntity != "stdin" &&
		(decomp.ActionType == "read" || decomp.ActionType == "write" || decomp.ActionType == "delete") {
		canon := ResolveCanonicalPath(decomp.TargetEntity, workspaceRoot)
		if IsPathOutsideWorkspaceCanonical(workspaceRoot, canon) {
			escapes = true
			res = "file://" + filepath.ToSlash(canon)
		}
	}
	if escapes && (res == "" || res == "repo:local" || strings.HasPrefix(res, "workspace://")) {
		escaping := FindEscapingTargets(workspaceRoot, fullCommand)
		if len(escaping) > 0 {
			res = "file://" + filepath.ToSlash(escaping[0])
		} else {
			res = "outside-workspace://root"
		}
	}
	return action, res, escapes
}

// ListSessionZSPStatus inspects the ZSP cryptographic posture and grant ledger for a session.
func ListSessionZSPStatus(zspDir, sessionID, clientType string) (*ZSPStatusReport, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	svid, _, minter, pepSecret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return nil, err
	}
	engine := NewZSPEngine(minter, pepSecret)
	grants, err := loadSessionGrants(zspDir, sessionID, engine)
	if err != nil {
		return nil, err
	}
	report := &ZSPStatusReport{
		SessionID:          sessionID,
		Principal:          svid,
		StandingPrivileges: "NONE (Starting Permission Set: ZERO / ZSP Active)",
		ActiveGrants:       []types.TaskGrant{},
	}
	now := time.Now().UTC()
	for _, g := range grants {
		if !g.IsBurned && g.RemainingUses > 0 && now.Before(g.ExpiresAt) {
			report.ActiveGrants = append(report.ActiveGrants, *g)
		} else {
			report.BurnedOrExpired = append(report.BurnedOrExpired, *g)
		}
	}

	if data, err := os.ReadFile(filepath.Join(zspDir, "lineage.jsonl")); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		start := 0
		if len(lines) > 10 {
			start = len(lines) - 10
		}
		for _, ln := range lines[start:] {
			var p types.AuditLineageProof
			if json.Unmarshal([]byte(ln), &p) == nil && (sessionID == "" || p.SessionID == sessionID) {
				report.RecentLineage = append(report.RecentLineage, p)
			}
		}
	}
	return report, nil
}

// RevokeSessionZSPGrants burns one specific grant or all grants in sessionID immediately.
func RevokeSessionZSPGrants(zspDir, sessionID, grantID string) (int, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	secret, err := loadOrCreatePEPSecret(zspDir)
	if err != nil {
		return 0, err
	}
	engine := NewZSPEngine(nil, secret)
	revoked := 0
	err = withZSPStoreLock(zspDir, "grants-"+sessionID, func() error {
		grants, loadErr := loadSessionGrants(zspDir, sessionID, engine)
		if loadErr != nil {
			return loadErr
		}
		for _, g := range grants {
			if grantID != "" && g.GrantID != grantID {
				continue
			}
			// A revoked approval must not come back while the control plane is down.
			if g.Approval != nil {
				if err := ForgetHistory(zspDir, g.Approval.Request); err != nil {
					return err
				}
			}
			// Also invalidate duplicate native precheck decisions for a grant
			// already exhausted by its first callback.
			if err := writeFileAtomic(nativeGrantRevocationPath(zspDir, g.GrantID), []byte("revoked"), 0600); err != nil {
				return err
			}
			if !g.IsBurned {
				g.IsBurned = true
				g.RemainingUses = 0
				g.BurnReason = "Revoked by operator"
				if err := withZSPStoreLock(zspDir, "grantspend-"+permitBudget(g), func() error {
					return engine.savePermit(zspDir, g)
				}); err != nil {
					return err
				}
				revoked++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

// CollectAllWorkstationGrants returns all ZSP TaskGrants found across all sessions on the workstation.
func CollectAllWorkstationGrants(zspDir string) ([]*types.TaskGrant, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	grantsBase := filepath.Join(zspDir, "grants")
	sessDirs, err := os.ReadDir(grantsBase)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var allGrants []*types.TaskGrant
	for _, sd := range sessDirs {
		if !sd.IsDir() {
			continue
		}
		sessPath := filepath.Join(grantsBase, sd.Name())
		files, err := os.ReadDir(sessPath)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(sessPath, f.Name()))
			if err != nil {
				continue
			}
			var g types.TaskGrant
			if err := json.Unmarshal(data, &g); err == nil && g.GrantID != "" {
				allGrants = append(allGrants, &g)
			}
		}
	}
	sort.Slice(allGrants, func(i, j int) bool {
		return allGrants[i].IssuedAt.After(allGrants[j].IssuedAt)
	})
	return allGrants, nil
}

// SyncWorkstationGrants transmits all local TaskGrants with rich details to the Control Plane.
func SyncWorkstationGrants(serverURL string, zspDir string) (int, error) {
	grants, err := CollectAllWorkstationGrants(zspDir)
	if err != nil || len(grants) == 0 {
		return 0, err
	}
	serverURL = strings.TrimRight(serverURL, "/")
	if serverURL == "" || serverURL == "off" || serverURL == "none" {
		return 0, nil
	}
	data, err := json.Marshal(grants)
	if err != nil {
		return 0, err
	}
	client := httptransport.New(5 * time.Second)
	req, err := http.NewRequest(http.MethodPost, serverURL+"/api/v1/zsp/grants/sync", bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if credsData, err := os.ReadFile(state.CredentialsPath()); err == nil && len(credsData) > 0 {
		var creds struct {
			SessionToken string `json:"session_token"`
		}
		if json.Unmarshal(credsData, &creds) == nil && creds.SessionToken != "" {
			req.Header.Set("Authorization", "Bearer "+creds.SessionToken)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("control plane returned status %d", resp.StatusCode)
	}
	var syncRes struct {
		Count    *int `json:"count"`
		Rejected int  `json:"rejected"`
	}
	if json.NewDecoder(resp.Body).Decode(&syncRes) == nil && syncRes.Count != nil {
		return *syncRes.Count, nil
	}
	return len(grants), nil
}

func isGrantSessionMatched(g *types.TaskGrant, sessionID string) bool {
	return g != nil && sessionID != "" && g.SessionID == sessionID
}

func allLinkedDirs(currentSession string, g *types.TaskGrant) []string {
	seen := make(map[string]struct{})
	var dirs []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			dirs = append(dirs, s)
		}
	}
	add(currentSession)
	if g != nil {
		add(g.SessionID)
		add(g.RequestingSessionID)
		for _, l := range g.LinkedSessionIDs {
			add(l)
		}
	}
	return dirs
}
