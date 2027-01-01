package authz

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
)

// Approval Coach: BAP learns from the developer's own yes and no, with no model in the loop.
//
// When approving a request the developer may say "remember this". BAP then stores a signed rule for
// that exact command, in that workspace, and mints the same single-use permit by itself the next time.
// The rule is deliberately narrow:
//   - exact command text under the same shell; no variables, pipes, chains or substitutions;
//   - files named on the command line are pinned by SHA-256, so editing one asks again;
//   - no match while a workspace file could run in place of the program (python.cmd beside python);
//   - never for effects that auto-approve may not cover (publish, delete, admin, network egress),
//     hard denies, governance actions or targets outside the workspace;
//   - expires (default 7 days, maximum 30), is revocable, and a later deny removes it.
// Only an interactive human approval creates a rule. Nothing here counts how often the agent asked.

// DelegationRememberedRule marks a permit minted from a rule the developer asked BAP to remember.
const DelegationRememberedRule = "remembered_rule"

const (
	DefaultRememberTTL = 7 * 24 * time.Hour
	MaxRememberTTL     = 30 * 24 * time.Hour
	// CoachSuggestAfter is how many approvals of one command make BAP suggest remembering it.
	CoachSuggestAfter = 3

	maxPinnedFileBytes = 10 << 20
)

// AnyAgent is the owner of a rule its person widened to every agent.
const AnyAgent = "*"

// ControlPlanePin returns the key ID of the control plane this machine is pinned to, or "". cmd
// registers it. A rule made under one pin does not survive a move to another.
var ControlPlanePin func() string

func currentPin() string {
	if ControlPlanePin == nil {
		return ""
	}
	return ControlPlanePin()
}

// ErrNotRememberable says why a request can only ever be approved one at a time.
var ErrNotRememberable = errors.New("this request cannot be remembered")

// RememberedRule is one developer-approved command that BAP may permit again without asking.
type RememberedRule struct {
	ID        string            `json:"id"`
	Command   string            `json:"command"`
	Workspace string            `json:"workspace"`
	Shell     string            `json:"shell"`
	Actions   []string          `json:"actions"`
	Resources []string          `json:"resources"`
	Files     map[string]string `json:"files,omitempty"` // path -> SHA-256 at the time of approval
	CreatedAt time.Time         `json:"created_at"`
	ExpiresAt time.Time         `json:"expires_at"`
	CreatedBy string            `json:"created_by"`
	RequestID string            `json:"request_id"`
	// Session and Scope are set only on approve-for-this-session rules (see approval_session.go).
	Session string `json:"session,omitempty"`
	Scope   string `json:"scope,omitempty"`
	// Owner is the agent (client type) the rule is for, or AnyAgent. ControlPlane is the pinned
	// control plane's key ID when the rule was made.
	Owner        string `json:"owner,omitempty"`
	ControlPlane string `json:"control_plane,omitempty"`
	// Approval is the passkey record the rule was made from, which passkey mode requires.
	Approval  *passkey.Record `json:"approval,omitempty"`
	Signature string          `json:"signature"`
}

func rulesDir(zspDir string) string { return filepath.Join(zspDir, "remembered") }

func rulePath(zspDir, id string) string {
	return filepath.Join(rulesDir(zspDir), sanitizeZSPKey(id)+".json")
}

func ruleSignature(secret string, r RememberedRule) string {
	r.Signature = ""
	data, _ := json.Marshal(r) // map keys are marshalled in sorted order
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("remembered-rule\x00"))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// plainCommand reports whether the text alone says what will run.
func plainCommand(command string) bool {
	return command != "" && !strings.ContainsAny(command, ";&|<>`$%!(){}\r\n")
}

// commandWords splits a plain command on spaces, keeping quoted words together.
func commandWords(command string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	for _, c := range command {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t':
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}

// shadowedProgram returns a workspace file that a shell could run instead of the named program.
// cmd.exe looks in the working folder before PATH.
func shadowedProgram(program, workspace string) string {
	if program == "" || strings.ContainsAny(program, `/\`) {
		return ""
	}
	for _, ext := range []string{"", ".exe", ".com", ".cmd", ".bat", ".ps1"} {
		if info, err := os.Stat(filepath.Join(workspace, program+ext)); err == nil && info.Mode().IsRegular() {
			return program + ext
		}
	}
	return ""
}

// PinnedFiles hashes the existing files a command names, so that a changed script is a new question.
// It cannot see what those files import or what a build tool compiles.
func PinnedFiles(command, workspace string) (map[string]string, error) {
	files := map[string]string{}
	words := commandWords(command)
	if len(words) > 0 {
		if local := shadowedProgram(words[0], workspace); local != "" {
			return nil, fmt.Errorf("%w: %s in the workspace could run instead of %s", ErrNotRememberable, local, words[0])
		}
	}
	for i, word := range words {
		if i > 0 && strings.HasPrefix(word, "-") {
			_, value, found := strings.Cut(word, "=")
			if !found {
				continue
			}
			word = value
		}
		path := word
		if !filepath.IsAbs(path) {
			if i == 0 && !strings.ContainsAny(path, `/\`) {
				continue // a program found on PATH
			}
			path = filepath.Join(workspace, path)
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxPinnedFileBytes {
			return nil, fmt.Errorf("%w: %s is too large to pin", ErrNotRememberable, word)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot read %s", ErrNotRememberable, word)
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%w: cannot read %s", ErrNotRememberable, word)
		}
		files[word] = hex.EncodeToString(h.Sum(nil))
	}
	return files, nil
}

// effectsRememberable applies the same limits as step-up auto-approve, plus the workspace boundary.
func effectsRememberable(policy *PermissionPolicy, actions, resources []string) error {
	if len(actions) == 0 || len(resources) == 0 {
		return fmt.Errorf("%w: it names no effect", ErrNotRememberable)
	}
	if hits := FindHighRiskEscalationActions(actions); len(hits) > 0 {
		return fmt.Errorf("%w: %v changes policy or privileges", ErrNotRememberable, hits)
	}
	for _, r := range resources {
		if !policy.InBoundary(r) {
			return fmt.Errorf("%w: %s is outside the workspace", ErrNotRememberable, r)
		}
	}
	for _, view := range [][]string{resources, {"workspace://current"}} {
		ev := policy.Evaluate(actions, view)
		if len(ev.Denied) > 0 {
			return fmt.Errorf("%w: policy denies %s", ErrNotRememberable, FormatPairs(ev.Denied))
		}
		for _, d := range ev.NeedsApproval {
			if d.NoAutoApprove {
				return fmt.Errorf("%w: %s always needs a person (publish, delete, admin or network)", ErrNotRememberable, d.Action)
			}
		}
	}
	return nil
}

// CheckRememberable returns the files a rule for this request would pin, or why there can be no rule.
func CheckRememberable(zspDir string, p PendingApproval) (map[string]string, error) {
	if p.Command == "" || p.Workspace == "" {
		return nil, fmt.Errorf("%w: only a shell command can be remembered", ErrNotRememberable)
	}
	if !plainCommand(p.Command) {
		return nil, fmt.Errorf("%w: the command has pipes, chains, variables or substitutions", ErrNotRememberable)
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, p.SessionID, p.ClientType)
	if err != nil {
		return nil, err
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return nil, err
	}
	if err := effectsRememberable(policy, p.Actions, p.Resources); err != nil {
		return nil, err
	}
	return PinnedFiles(p.Command, p.Workspace)
}

// RememberApproved stores a rule for a request a human has just approved. Callers must have verified
// the human (terminal one-time code); an agent must never reach this function.
func RememberApproved(zspDir string, p PendingApproval, ttl time.Duration, by string, anyAgent ...bool) (*RememberedRule, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	if p.Status != "approved" {
		return nil, fmt.Errorf("%w: request %s was not approved", ErrNotRememberable, p.ID)
	}
	files, err := CheckRememberable(zspDir, p)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = DefaultRememberTTL
	}
	if ttl > MaxRememberTTL {
		ttl = MaxRememberTTL
	}
	secret, err := loadOrCreatePEPSecret(zspDir)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	rule := RememberedRule{
		ID: "rule-" + hex.EncodeToString(b), Command: strings.TrimSpace(p.Command), Workspace: canonicalBatchWorkspace(p.Workspace),
		Shell:   batchShell([]string{p.Shell}),
		Actions: uniqueSorted(p.Actions), Resources: uniqueSorted(p.Resources), Files: files,
		CreatedAt: now, ExpiresAt: now.Add(ttl), CreatedBy: by, RequestID: p.ID, Approval: p.Approval,
		Owner: p.ClientType, ControlPlane: currentPin(),
	}
	if len(anyAgent) > 0 && anyAgent[0] {
		rule.Owner = AnyAgent
	}
	if len(rule.Files) == 0 {
		rule.Files = nil
	}
	if !ruleApproved(rule) {
		return nil, fmt.Errorf("%w: the request was not approved with a passkey for this", ErrPasskeyRequired)
	}
	rule.Signature = ruleSignature(secret, rule)
	data, err := json.MarshalIndent(rule, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := ForgetCommand(zspDir, rule.Command, p.Workspace); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(rulePath(zspDir, rule.ID), data, 0600); err != nil {
		return nil, err
	}
	return &rule, nil
}

// ListRememberedRules returns the correctly signed rules, expired ones included, newest first. Being
// listed permits nothing: whatever matches a rule also checks ruleApproved.
func ListRememberedRules(zspDir string) ([]RememberedRule, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	entries, err := os.ReadDir(rulesDir(zspDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	secret, err := loadOrCreatePEPSecret(zspDir)
	if err != nil {
		return nil, err
	}
	var out []RememberedRule
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rulesDir(zspDir), e.Name()))
		if err != nil {
			continue
		}
		var r RememberedRule
		if json.Unmarshal(data, &r) != nil || r.ID+".json" != e.Name() ||
			!hmac.Equal([]byte(ruleSignature(secret, r)), []byte(r.Signature)) {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// MatchRememberedRule returns the live rule for exactly this command, shell and workspace, or nil. A
// missing, expired, tampered or outdated rule means the developer is asked again. It does not ask
// who is running: permitting goes through matchRememberedRuleFor.
func MatchRememberedRule(zspDir, command, workspace string, shell ...string) *RememberedRule {
	return matchRememberedRuleFor(zspDir, "", command, workspace, shell...)
}

// matchRememberedRuleFor also needs the rule to be this agent's. An empty agent skips that check.
func matchRememberedRuleFor(zspDir, agent, command, workspace string, shell ...string) *RememberedRule {
	command = strings.TrimSpace(command)
	if workspace == "" || !plainCommand(command) {
		return nil
	}
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return nil
	}
	ws := canonicalBatchWorkspace(workspace)
	for _, r := range rules {
		if r.ControlPlane != currentPin() || agent != "" && r.Owner != agent && r.Owner != AnyAgent {
			continue
		}
		if r.Session != "" || r.Command != command || r.Workspace != ws || r.Shell != batchShell(shell) || !time.Now().Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.CreatedAt) > MaxRememberTTL || !ruleApproved(r) {
			continue
		}
		files, err := PinnedFiles(command, workspace)
		if err != nil || len(files) != len(r.Files) {
			continue
		}
		same := true
		for name, sum := range r.Files {
			same = same && files[name] == sum
		}
		if same {
			rule := r
			return &rule
		}
	}
	return nil
}

// ForgetRememberedRule removes one rule by ID. Removing only ever tightens.
func ForgetRememberedRule(zspDir, id string) error {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	if err := os.Remove(rulePath(zspDir, id)); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no remembered rule %q", id)
		}
		return err
	}
	return nil
}

// ForgetCommand removes every rule for a command in a workspace and reports how many.
func ForgetCommand(zspDir, command, workspace string) (int, error) {
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return 0, err
	}
	n, ws := 0, canonicalBatchWorkspace(workspace)
	scope, scopeErr := SessionScope(command)
	for _, r := range rules {
		covers := r.Command == strings.TrimSpace(command) || (scopeErr == nil && r.Scope == scope)
		if covers && r.Workspace == ws {
			if err := ForgetRememberedRule(zspDir, r.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// ApprovalHistory counts the developer's own decisions on this command in this workspace.
func ApprovalHistory(zspDir, command, workspace string) (approved, denied int) {
	list, err := ListPendingApprovals(zspDir)
	if err != nil {
		return 0, 0
	}
	ws := canonicalBatchWorkspace(workspace)
	for _, p := range list {
		if p.Command == "" || strings.TrimSpace(p.Command) != strings.TrimSpace(command) || canonicalBatchWorkspace(p.Workspace) != ws {
			continue
		}
		switch p.Status {
		case "approved":
			approved++
		case "denied":
			denied++
		}
	}
	return approved, denied
}

func uniqueSorted(values []string) []string {
	out := []string{}
	for _, v := range values {
		if !containsExact(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func allIn(values, allowed []string) bool {
	for _, v := range values {
		if !containsExact(allowed, v) {
			return false
		}
	}
	return true
}

// authorizeRememberedRule mints and spends a single-use permit when a remembered rule covers exactly
// this command and its effects. matched is false when there is no such rule.
func authorizeRememberedRule(zspDir, sessionID, clientType, command, workspace string, checks []ZSPActionCheck, consume bool, ancestry []string, shell ...string) (svid *types.CryptographicAgentSVID, grant *types.TaskGrant, proof *types.AuditLineageProof, matched bool, err error) {
	rule := matchRule(zspDir, sessionID, clientType, command, workspace, shell...)
	if rule == nil || len(checks) == 0 {
		return nil, nil, nil, false, nil
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return nil, nil, nil, false, nil
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return nil, nil, nil, false, nil
	}
	actions, resources, decision := EvaluateApprovalScope(policy, checks, workspace, sessionID)
	actions, resources = uniqueSorted(actions), uniqueSorted(resources)
	if len(decision.Denied) > 0 || !allIn(actions, rule.Actions) || !allIn(resources, rule.Resources) ||
		effectsRememberable(policy, actions, resources) != nil {
		return nil, nil, nil, false, nil
	}
	err = withZSPStoreLock(zspDir, "auto-"+sessionID+"-"+batchCommandHash(batchShell(shell)+"\x00"+command), func() error {
		var checkErr error
		svid, grant, proof, checkErr = VerifyOrConsumeSessionZSPChecks(zspDir, sessionID, clientType, checks, command, workspace, consume, ancestry, shell...)
		if checkErr == nil {
			return nil
		}
		binding := &types.TaskGrant{CommandHash: batchCommandHash(command), WorkspaceRoot: canonicalBatchWorkspace(workspace),
			PolicyHash: batchPolicyHash(policy), Shell: batchShell(shell), RuleID: rule.ID}
		var mintErr error
		if grant, _, mintErr = submitTaskEnvelopeBound(zspDir, sessionID, clientType, "TASK_EXECUTION", "Remembered rule "+rule.ID, command,
			actions, resources, rule.CreatedBy, DelegationRememberedRule, 1, 30*time.Second, binding); mintErr != nil {
			return mintErr
		}
		svid, grant, proof, mintErr = VerifyOrConsumeSessionZSPChecks(zspDir, sessionID, clientType, checks, command, workspace, consume, ancestry, shell...)
		return mintErr
	})
	return svid, grant, proof, true, err
}
