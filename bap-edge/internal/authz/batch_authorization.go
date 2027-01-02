package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"bap-edge/pkg/types"
)

func batchCommandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return hex.EncodeToString(sum[:])
}

func canonicalBatchWorkspace(root string) string {
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs)
}

func batchPolicyHash(policy *PermissionPolicy) string {
	raw, _ := json.Marshal(policy)
	return batchCommandHash(string(raw))
}

func batchShell(shell []string) string {
	if len(shell) == 0 || strings.TrimSpace(shell[0]) == "" {
		return "auto"
	}
	return strings.ToLower(strings.TrimSpace(shell[0]))
}

func IsAutomaticBatchCandidate(command, workspace string, shell ...string) bool {
	if os.Getenv("BAP_ZSP_AUTO_GRANTS") == "0" {
		return false
	}
	_, ok := automaticBatchChecks(command, workspace, shell...)
	return ok
}

// hasUnsafeBatchSyntax reports shell syntax that can run or expand something the parser cannot see.
// Backticks, `$` and line breaks are never allowed. Parentheses and braces are literal text inside
// double quotes (every shell), and inside single quotes except where the shell may not treat single
// quotes as quoting (cmd, or auto on Windows). This lets a message such as "fix(scope): text" pass
// while `$(...)`, subshells, groups and function bodies outside quotes still fall back to the manual flow.
func hasUnsafeBatchSyntax(command, shell string) bool {
	singleIsLiteral := !(shell == "cmd" || (shell == "auto" && runtime.GOOS == "windows"))
	var quote rune
	for _, ch := range command {
		switch ch {
		case '`', '$', '\r', '\n':
			return true
		case '\'', '"':
			if quote == 0 {
				quote = ch
			} else if quote == ch {
				quote = 0
			}
		case '(', ')', '{', '}':
			if quote == '"' || (quote == '\'' && singleIsLiteral) {
				continue
			}
			return true
		}
	}
	return false
}

// automaticBatchChecks is deliberately narrower than manual task authorization.
// Unrecognized shell syntax/options always fall back to the existing grant flow.
func automaticBatchChecks(command, workspace string, shell ...string) ([]ZSPActionCheck, bool) {
	if workspace == "" || strings.TrimSpace(command) == "" || len(command) > 32768 {
		return nil, false
	}
	if hasUnsafeBatchSyntax(command, batchShell(shell)) {
		return nil, false
	}
	// The general parser accepts incomplete quotes; auto-authorization must not.
	var quote rune
	for _, ch := range command {
		if ch == '\'' || ch == '"' {
			if quote == 0 {
				quote = ch
			} else if quote == ch {
				quote = 0
			}
		}
	}
	if quote != 0 {
		return nil, false
	}
	pipe, err := ParseAST(command)
	if err != nil || pipe == nil || len(pipe.Nodes) == 0 || len(pipe.Nodes) > 64 {
		return nil, false
	}
	var checks []ZSPActionCheck
	for _, node := range pipe.Nodes {
		if len(node.Args) == 0 || len(node.SubCommands) > 0 || node.Operator == "&" {
			return nil, false
		}
		// An environment prefix (GOFLAGS=-toolexec=..., LD_PRELOAD=...) can change what an
		// allowed program runs, and the classifier does not see it. A human decides those.
		if len(node.Assignments) > 0 {
			return nil, false
		}
		for _, redir := range node.Redirections {
			if !automaticNullRedirection(redir, batchShell(shell)) {
				return nil, false
			}
		}
		// Percent syntax is literal only in recognized Git format arguments,
		// and never automatically authorized when CMD could expand it.
		for i, arg := range node.Args {
			if i > 0 && (LooksLikeCredentialPath(arg) || isCredentialStorePath(ResolveCanonicalPath(arg, workspace))) {
				return nil, false
			}
			if strings.Contains(arg, "%") && (i < 2 || node.Args[0] != "git" || node.Args[1] != "log" ||
				(!strings.HasPrefix(arg, "--format=") && !strings.HasPrefix(arg, "--pretty=")) ||
				batchShell(shell) == "cmd" || (batchShell(shell) == "auto" && runtime.GOOS == "windows")) {
				return nil, false
			}
		}
		// Independently validated null stderr redirection needs no write scope.
		analysisCommand := joinArgsQuoted(node.Args)
		executable := strings.ToLower(node.Args[0])
		if executable == "git" || executable == "git.exe" {
			if !automaticGitInspection(node.Args) {
				return nil, false
			}
		} else {
			// Only simple inspection tools or local development effects.
			action, _, _ := ResolveZSPActionAndResource(analysisCommand, node.Args[0], strings.Join(node.Args[1:], " "), "", "", workspace)
			switch executable {
			case "cat", "type", "head", "tail", "wc", "ls", "dir", "grep", "findstr":
				if !isLocalReadAction(action) {
					return nil, false
				}
			default:
				// Build, test and similar local development actions are candidates; whether they are
				// granted is decided by the layers (the build-test control) in
				// AuthorizeSessionCommandBatch. localEffect keeps installs, publishing, network,
				// interpreters and credentials out of this path whatever the policy says.
				if !autoGrantCeiling(action) && !(isProjectScript(node.Args, workspace) && HandoffEnabled()) {
					return nil, false
				}
			}
		}
		atomic := ResolveZSPCommandChecks(analysisCommand, node.Args[0], strings.Join(node.Args[1:], " "), "", "", workspace)
		if len(atomic) != 1 {
			return nil, false
		}
		check := atomic[0]
		if check.EscapesWorkspace || IsHighRiskEscalationAction(check.Action) || isCredentialStorePath(check.CanonicalResource) ||
			((executable == "git" || executable == "git.exe") && !autoGrantCeiling(check.Action)) {
			return nil, false
		}
		checks = append(checks, check)
	}
	return checks, true
}

// isInterpreterAction reports actions that run arbitrary scripts or programs (python, node, go run,
// package-manager run/exec). They are never automatic candidates, even if a policy toggle allows them.
// dev:test:exec (a recognised test runner) is the one exec action that is not an interpreter.
func isInterpreterAction(action string) bool {
	a := strings.ToLower(action)
	if a == "dev:test:exec" || a == projectScriptAction {
		return false
	}
	return strings.HasSuffix(a, ":exec") || strings.HasSuffix(a, ":run") || strings.HasPrefix(a, "dev:node:")
}

func automaticNullRedirection(r Redirection, shell string) bool {
	if r.Operator != "2>" {
		return false
	}
	posix := shell == "bash" || shell == "sh" || shell == "zsh" || (shell == "auto" && runtime.GOOS != "windows")
	if posix {
		return r.Target == "/dev/null"
	}
	return runtime.GOOS == "windows" && (shell == "cmd" || shell == "auto" || shell == "powershell" || shell == "pwsh") && strings.EqualFold(r.Target, "NUL")
}

// automaticGitInspection answers one question: can the classifier see every effect of this git
// command? It does not decide allow versus approve; the signed policy does that, and the action
// ceiling (autoGrantCeiling) removes actions that never ride an automatic grant. Subcommands the
// classifier knows (checkout, merge, rebase, restore, stash, cherry-pick, pull, ...) are therefore
// candidates, and the policy toggles (git-local, git-sync, ...) decide whether they are granted.
func automaticGitInspection(args []string) bool {
	if len(args) < 2 || strings.HasPrefix(args[1], "-") {
		return false
	}
	// Flags that make git run another program or write somewhere the classifier cannot see.
	for _, arg := range args[2:] {
		lower := strings.ToLower(arg)
		for _, bad := range []string{"--output", "--ext-diff", "--textconv", "--exec", "--upload-pack", "--receive-pack", "--git-dir", "--work-tree", "--config-env", "--editor", "--open-files-in-pager"} {
			if lower == bad || strings.HasPrefix(lower, bad+"=") {
				return false
			}
		}
		if arg == "-O" || strings.HasPrefix(arg, "-O") && args[1] != "commit" || arg == "-x" && args[1] == "rebase" || arg == "-i" && args[1] == "rebase" {
			return false
		}
	}
	switch args[1] {
	case "tag":
		// The classifier reads `git tag` as an inspection, but creating a tag writes a ref.
		return false
	case "add", "stage":
		for _, arg := range args[2:] {
			if strings.HasPrefix(arg, "-") && arg != "-A" && arg != "--all" && arg != "-u" && arg != "--update" {
				return false
			}
		}
		return true
	case "commit":
		// A plain local commit is covered by the git-local toggle. Only the batch's own policy
		// re-check (AuthorizeSessionCommandBatch) decides whether it is allowed or needs a human,
		// so tightening git-local still asks. Flags that rewrite history, skip hooks, read a
		// message from a file or change the author stay with the manual flow.
		for i := 2; i < len(args); i++ {
			arg := args[i]
			switch {
			case arg == "-m" || arg == "--message" || arg == "-am" || arg == "-sm" || arg == "-asm":
				i++
				if i >= len(args) {
					return false
				}
			case strings.HasPrefix(arg, "--message="):
			case arg == "-a" || arg == "--all" || arg == "-s" || arg == "--signoff" || arg == "-as" ||
				arg == "-q" || arg == "--quiet" || arg == "--allow-empty":
			case strings.HasPrefix(arg, "-"):
				return false
			}
		}
		return true
	case "status":
		for _, arg := range args[2:] {
			switch arg {
			case "--short", "--branch", "-s", "-b", "-sb", "-bs", "--porcelain", "--porcelain=1", "--porcelain=2",
				"-u", "-uno", "-unormal", "-uall", "--untracked-files", "--ignored":
			default:
				if strings.HasPrefix(arg, "-") {
					return false
				}
			}
		}
	case "remote":
		if len(args) > 2 {
			switch strings.ToLower(args[2]) {
			case "add", "rename", "remove", "rm", "set-head", "set-branches", "set-url", "prune":
				return false
			}
		}
		return true
	case "symbolic-ref":
		nonFlags := 0
		for _, arg := range args[2:] {
			if !strings.HasPrefix(arg, "-") {
				nonFlags++
			}
		}
		if nonFlags > 1 {
			return false
		}
		return true
	case "rev-parse", "merge-base", "describe":
		for _, arg := range args[2:] {
			if strings.HasPrefix(arg, "--output") || strings.HasPrefix(arg, "-O") {
				return false
			}
		}
		return true
	case "branch":
		for _, arg := range args[2:] {
			switch arg {
			case "-v", "-vv", "-a", "--all", "-r", "--remotes", "--list", "--show-current":
			default:
				if strings.HasPrefix(arg, "-") {
					return false
				}
			}
		}
	case "diff":
		for _, arg := range args[2:] {
			if strings.HasPrefix(arg, "--output") || strings.HasPrefix(arg, "-O") {
				return false
			}
		}
	case "show":
		for _, arg := range args[2:] {
			if strings.HasPrefix(arg, "--output") || strings.HasPrefix(arg, "-O") {
				return false
			}
		}
	case "log":
		for i := 2; i < len(args); i++ {
			arg := args[i]
			switch arg {
			case "--oneline", "--graph", "--all", "--no-decorate", "--decorate", "--no-patch":
			case "-n", "--max-count":
				i++
				if i >= len(args) {
					return false
				}
				n, err := strconv.Atoi(args[i])
				if err != nil || n < 1 || n > 10000 {
					return false
				}
			default:
				if strings.HasPrefix(arg, "--format=") || strings.HasPrefix(arg, "--pretty=") {
					continue
				}
				if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
					if n, err := strconv.Atoi(arg[1:]); err == nil && n >= 1 && n <= 10000 {
						continue
					}
				}
				if !strings.HasPrefix(arg, "--max-count=") {
					return false
				}
				n, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-count="))
				if err != nil || n < 1 || n > 10000 {
					return false
				}
			}
		}
	default:
		// Not a subcommand with a special flag guard above. Whether it may ride an automatic grant
		// is decided by the action the classifier gives it (autoGrantCeiling) and then by policy.
		return true
	}
	return true
}

// autoGrantCeiling lists what may ever ride an automatic grant, whatever the policy says: effects the
// classifier cannot fully see or that leave the machine or destroy work. Everything else is decided by
// the signed permission policy alone (allow, approve or deny). This is the only code-level limit on
// the automatic path besides syntax and interpreters.
func autoGrantCeiling(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	if a == "" || isInterpreterAction(a) {
		return false
	}
	if strings.HasPrefix(a, "git:") {
		for _, never := range []string{":delete", ":push", ":hard", ":force", ":discard", ":url", ":exec", ":clone", "git:config", "git:remote", "git:symbolic-ref", "git:external", "git:rm"} {
			if strings.Contains(a, never) {
				return false
			}
		}
		// Action names vary (git:status, git:commit:write, git:pull:read); the list above is the limit.
		return true
	}
	return localEffect(a)
}

var effectShape = regexp.MustCompile(`^[a-z0-9][a-z0-9:_\-.]{1,62}$`)

var neverLocalParts = []string{
	":delete", ":push", ":install", ":publish", ":deploy", ":upload", ":exfil", ":sudo", ":admin", ":kill",
}
var neverLocalPrefixes = []string{"net:", "http", "db:", "cli:", "sys:", "iam:", "secret", "cred", "system:"}
var localPrefixes = []string{"dev:", "fs:file:write", "fs:file:edit", "git:commit", "git:branch:write", "git:add", "git:stash"}

// localEffect reports whether an action stays inside the local development loop.
func localEffect(action string) bool {
	if !effectShape.MatchString(action) {
		return false
	}
	for _, p := range neverLocalPrefixes {
		if strings.HasPrefix(action, p) {
			return false
		}
	}
	for _, part := range neverLocalParts {
		if strings.Contains(action, part) {
			return false
		}
	}
	for _, p := range localPrefixes {
		if strings.HasPrefix(action, p) {
			return true
		}
	}
	return false
}

// AuthorizeSessionCommandBatch reuses existing authority before trying an exact,
// single-use automatic grant. It never raises an approval or auto-grants a mixed
// allow/approve batch. Cedar/invariant evaluation must succeed before calling it.
// A refusal a person should resolve by running the command is marked with ErrHandoff.
func AuthorizeSessionCommandBatch(zspDir, sessionID, clientType, command, workspace string, checks []ZSPActionCheck, consume bool, ancestry []string, shell ...string) (*types.CryptographicAgentSVID, *types.TaskGrant, *types.AuditLineageProof, error) {
	svid, grant, proof, err := authorizeSessionCommandBatch(zspDir, sessionID, clientType, command, workspace, checks, consume, ancestry, shell...)
	if err != nil && handsOver(zspDir, sessionID, clientType, command, workspace, checks, err) {
		return svid, nil, nil, fmt.Errorf("%w: %w", ErrHandoff, err)
	}
	return svid, grant, proof, err
}

func authorizeSessionCommandBatch(zspDir, sessionID, clientType, command, workspace string, checks []ZSPActionCheck, consume bool, ancestry []string, shell ...string) (*types.CryptographicAgentSVID, *types.TaskGrant, *types.AuditLineageProof, error) {
	svid, grant, proof, originalErr := VerifyOrConsumeSessionZSPChecks(zspDir, sessionID, clientType, checks, command, workspace, consume, ancestry, shell...)
	if originalErr == nil {
		return svid, grant, proof, nil
	}
	// A local flag can only restrict this path, never expand policy permissions.
	if os.Getenv("BAP_ZSP_AUTO_GRANTS") == "0" {
		return svid, grant, proof, originalErr
	}
	// A command the developer asked BAP to remember (Approval Coach). Any failure falls back to asking.
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	if rSVID, rGrant, rProof, matched, rErr := authorizeRememberedRule(zspDir, sessionID, clientType, command, workspace, checks, consume, ancestry, shell...); matched && rErr == nil {
		return rSVID, rGrant, rProof, nil
	}
	// Existing and remembered approvals have had their turn; no automatic permit for these.
	if handsOver(zspDir, sessionID, clientType, command, workspace, checks, nil) {
		return svid, grant, proof, originalErr
	}
	derived, eligible := automaticBatchChecks(command, workspace, shell...)
	if !eligible {
		return svid, grant, proof, originalErr
	}
	if zspDir == "" {
		zspDir = ResolveZSPDir()
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, sessionID, clientType)
	if err != nil {
		return svid, nil, nil, err
	}
	policy, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil {
		return svid, nil, nil, err
	}
	actions, resources := []string{}, []string{}
	for _, check := range derived {
		resource := resolveZSPCheckResource(check, workspace, sessionID)
		decision := policy.Evaluate([]string{check.Action}, []string{resource})
		if !policy.InBoundary(resource) || len(decision.Denied) != 0 || len(decision.NeedsApproval) != 0 {
			return svid, nil, nil, originalErr
		}
		if !containsExact(actions, check.Action) {
			actions = append(actions, check.Action)
		}
		if !containsExact(resources, resource) {
			resources = append(resources, resource)
		}
	}
	// Serialize mint/recheck/consume across concurrent identical requests. Grant
	// persistence itself uses the shared session lock and existing mint ceilings.
	err = withZSPStoreLock(zspDir, "auto-"+sessionID+"-"+batchCommandHash(batchShell(shell)+"\x00"+command), func() error {
		var checkErr error
		svid, grant, proof, checkErr = VerifyOrConsumeSessionZSPChecks(zspDir, sessionID, clientType, derived, command, workspace, consume, ancestry, shell...)
		if checkErr == nil {
			return nil
		}
		binding := &types.TaskGrant{CommandHash: batchCommandHash(command), WorkspaceRoot: canonicalBatchWorkspace(workspace), PolicyHash: batchPolicyHash(policy)}
		binding.Shell = batchShell(shell)
		grant, _, err = submitTaskEnvelopeBound(zspDir, sessionID, clientType, "TASK_EXECUTION", "Policy-authorized command batch", command, actions, resources, "", "policy_automatic_batch", 1, 30*time.Second, binding)
		if err != nil {
			return err
		}
		svid, grant, proof, err = VerifyOrConsumeSessionZSPChecks(zspDir, sessionID, clientType, derived, command, workspace, consume, ancestry, shell...)
		return err
	})
	return svid, grant, proof, err
}

func containsExact(values []string, value string) bool {
	for _, current := range values {
		if current == value {
			return true
		}
	}
	return false
}
