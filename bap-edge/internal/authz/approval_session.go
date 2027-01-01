package authz

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

// Approve for this session: the middle ground between approving one command and remembering one for
// days. It is a remembered rule bound to one agent session, and it matches a scope instead of exact
// text (an agent rarely types the same test command twice). Everything else is as for any remembered
// rule: created only by an interactive human approval, signed, limited to effects auto-approve may
// cover, spent as single-use permits, revocable with `bapedge zsp coach forget`.
//
// Scopes are an allowlist. A command that is not recognized here has no session scope and is asked
// about every time. Note what a scope means: `go test` compiles and runs the workspace's code, so
// approving it for a session approves whatever that code becomes during the session.

const (
	DefaultSessionRuleTTL = 4 * time.Hour
	MaxSessionRuleTTL     = 12 * time.Hour

	sessionRuleIDPrefix = "session-"
)

// IsSessionRuleID reports whether a permit's rule is an approve-for-this-session rule.
func IsSessionRuleID(id string) bool { return strings.HasPrefix(id, sessionRuleIDPrefix) }

var (
	scopeCountValue    = regexp.MustCompile(`^[0-9]{1,4}$`)
	scopeDurationValue = regexp.MustCompile(`^[0-9]{1,5}(ms|s|m|h)$`)
)

// goScopeFlags are the flags a session-scoped go command may carry. A nil value means the flag takes
// none. Anything else (-exec, -toolexec, -o, -overlay, -ldflags, ...) is a new question.
var goScopeFlags = map[string]map[string]func(string) bool{
	"test": {
		"-v": nil, "-race": nil, "-short": nil, "-failfast": nil, "-cover": nil, "-json": nil,
		"-count": scopeCountValue.MatchString, "-timeout": scopeDurationValue.MatchString,
		"-run": func(v string) bool { return v != "" },
	},
	"vet": {"-v": nil},
	// Not go build: it leaves an executable in the workspace.
}

// insideDir reports whether p is a relative path that cannot leave the folder it is resolved in.
func insideDir(p string) bool {
	if p == "" || strings.HasPrefix(p, "-") || strings.ContainsAny(p, `:*?~`) {
		return false
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// stripLeadingCD unwraps a single harmless leading "cd <subdir>;" or "cd <subdir> &&" when <subdir>
// stays strictly inside the workspace and the remaining command is a plain command with no further
// chains, pipes, variables, or substitutions.
func stripLeadingCD(command string) (dir, rest string, ok bool) {
	trimmed := strings.TrimSpace(command)
	sepIdx := -1
	sepLen := 0
	if i := strings.Index(trimmed, "&&"); i >= 0 {
		sepIdx, sepLen = i, 2
	}
	if i := strings.IndexByte(trimmed, ';'); i >= 0 && (sepIdx < 0 || i < sepIdx) {
		sepIdx, sepLen = i, 1
	}
	if sepIdx < 0 {
		return "", "", false
	}
	prefix := strings.TrimSpace(trimmed[:sepIdx])
	after := strings.TrimSpace(trimmed[sepIdx+sepLen:])
	if !plainCommand(prefix) || !plainCommand(after) {
		return "", "", false
	}
	w := commandWords(prefix)
	if len(w) != 2 || !strings.EqualFold(w[0], "cd") || !insideDir(w[1]) {
		return "", "", false
	}
	return path.Clean(strings.ReplaceAll(w[1], `\`, "/")), after, true
}

// SessionScope returns what approving command for a session would cover, such as
// "go test in bap-edge", or an error saying why it can only be approved once.
func SessionScope(command string) (string, error) {
	trimmed := strings.TrimSpace(command)
	dir := "."
	cdUsed := false
	if !plainCommand(trimmed) {
		cdDir, rest, ok := stripLeadingCD(trimmed)
		if !ok {
			return "", fmt.Errorf("%w: the command has pipes, chains, variables or substitutions", ErrNotRememberable)
		}
		dir, trimmed, cdUsed = cdDir, rest, true
	}
	unsupported := fmt.Errorf("%w for a session: only go test and go vet have a session scope", ErrNotRememberable)
	words := commandWords(trimmed)
	if len(words) < 2 || words[0] != "go" {
		return "", unsupported
	}
	words = words[1:]
	if words[0] == "-C" {
		if cdUsed || len(words) < 3 || !insideDir(words[1]) {
			return "", fmt.Errorf("%w for a session: -C must name a folder inside the workspace", ErrNotRememberable)
		}
		dir = path.Clean(strings.ReplaceAll(words[1], `\`, "/"))
		words = words[2:]
	}
	sub := words[0]
	flags, ok := goScopeFlags[sub]
	if !ok {
		return "", unsupported
	}
	for i := 1; i < len(words); i++ {
		word := words[i]
		if !strings.HasPrefix(word, "-") {
			if word != "." && !strings.HasPrefix(word, "./") && !strings.HasPrefix(word, `.\`) || !insideDir(word) {
				return "", fmt.Errorf("%w for a session: %s is not a package inside the workspace", ErrNotRememberable, word)
			}
			continue
		}
		name, value, inline := strings.Cut(word, "=")
		valid, known := flags[name]
		switch {
		case !known, valid == nil && inline:
			return "", fmt.Errorf("%w for a session: %s needs its own approval", ErrNotRememberable, name)
		case valid == nil:
			continue
		case !inline:
			if i++; i >= len(words) {
				return "", fmt.Errorf("%w for a session: %s has no value", ErrNotRememberable, name)
			}
			value = words[i]
		}
		if !valid(value) {
			return "", fmt.Errorf("%w for a session: unexpected value for %s", ErrNotRememberable, name)
		}
	}
	if dir == "." {
		return "go " + sub + " in the workspace folder", nil
	}
	return "go " + sub + " in " + dir, nil
}

// CheckSessionApprovable returns the scope a session rule for this request would cover, or why there
// can be none.
func CheckSessionApprovable(zspDir string, p PendingApproval) (string, error) {
	tool, isTool := SessionApprovableTool(p)
	file, isFile := SessionApprovableFile(p)
	scope, err := tool+" with any arguments", error(nil)
	switch {
	case isFile:
		scope = "edit " + file
	case !isTool:
		scope, err = SessionScope(p.Command)
	}
	if err != nil {
		return "", err
	}
	if p.SessionID == "" || p.SessionID == "default" {
		return "", fmt.Errorf("%w for a session: the request does not identify its session", ErrNotRememberable)
	}
	if p.RequestingSessionID != "" && p.RequestingSessionID != p.SessionID {
		return "", fmt.Errorf("%w for a session: the request links two sessions", ErrNotRememberable)
	}
	if isFile {
		if err := fileEffectsApprovable(zspDir, p); err != nil {
			return "", err
		}
		return scope, nil
	}
	if isTool {
		if err := toolEffectsApprovable(zspDir, p); err != nil {
			return "", err
		}
		return scope, nil
	}
	normalized := p
	if !plainCommand(strings.TrimSpace(p.Command)) {
		if _, rest, ok := stripLeadingCD(p.Command); ok {
			normalized.Command = rest
		}
	}
	if _, err := CheckRememberable(zspDir, normalized); err != nil {
		return "", err
	}
	return scope, nil
}

// ApproveForSession stores a session rule for a request a human has just approved. Callers must have
// verified the human (terminal one-time code); an agent must never reach this function.
func ApproveForSession(zspDir string, p PendingApproval, ttl time.Duration, by string) (*RememberedRule, error) {
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	if p.Status != "approved" {
		return nil, fmt.Errorf("%w: request %s was not approved", ErrNotRememberable, p.ID)
	}
	scope, err := CheckSessionApprovable(zspDir, p)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = DefaultSessionRuleTTL
	}
	if ttl > MaxSessionRuleTTL {
		ttl = MaxSessionRuleTTL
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
		ID: sessionRuleIDPrefix + hex.EncodeToString(b), Session: p.SessionID, Scope: scope,
		Command: strings.TrimSpace(p.Command), Workspace: canonicalBatchWorkspace(p.Workspace),
		Shell:   batchShell([]string{p.Shell}),
		Actions: uniqueSorted(p.Actions), Resources: uniqueSorted(p.Resources),
		CreatedAt: now, ExpiresAt: now.Add(ttl), CreatedBy: by, RequestID: p.ID, Approval: p.Approval,
		Owner: p.ClientType, ControlPlane: currentPin(),
	}
	if !ruleApproved(rule) {
		return nil, fmt.Errorf("%w: the request was not approved with a passkey for this session", ErrPasskeyRequired)
	}
	rule.Signature = ruleSignature(secret, rule)
	data, err := json.MarshalIndent(rule, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(rulePath(zspDir, rule.ID), data, 0600); err != nil {
		return nil, err
	}
	return &rule, nil
}

// matchSessionRule returns the live rule under which this session may run command, or nil.
func matchSessionRule(zspDir, sessionID, command, workspace string, shell ...string) *RememberedRule {
	if sessionID == "" || workspace == "" {
		return nil
	}
	scope, err := SessionScope(command)
	if err != nil || shadowedProgram("go", workspace) != "" {
		return nil
	}
	rules, err := ListRememberedRules(zspDir)
	if err != nil {
		return nil
	}
	ws := canonicalBatchWorkspace(workspace)
	for _, r := range rules {
		if r.Session != sessionID || r.Scope != scope || !IsSessionRuleID(r.ID) || r.Workspace != ws || r.Shell != batchShell(shell) ||
			!time.Now().Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.CreatedAt) > MaxSessionRuleTTL || r.ControlPlane != currentPin() || !ruleApproved(r) {
			continue
		}
		rule := r
		return &rule
	}
	return nil
}

// matchRule finds the rule that covers command for this session: an exact remembered command first,
// then a session scope.
func matchRule(zspDir, sessionID, agent, command, workspace string, shell ...string) *RememberedRule {
	if rule := matchRememberedRuleFor(zspDir, agent, command, workspace, shell...); rule != nil {
		return rule
	}
	return matchSessionRule(zspDir, sessionID, command, workspace, shell...)
}
