package authz

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ReadExemptProvider reports the control-plane-managed zsp_read_exempt setting for this
// machine from the verified, signed policy state. It is registered by the cmd package (the
// policy store imports authz, so authz cannot import it). Nil means "no managed setting".
var ReadExemptProvider func() bool

// readOnlyInspectionTools are native agent tools that only read or search files.
var readOnlyInspectionTools = map[string]bool{
	"read": true, "view": true, "read_file": true, "view_file": true, "show_file": true,
	"get_file": true, "glob": true, "grep": true, "ls": true, "dir": true, "list": true,
	"list_dir": true, "list_directory": true, "list_files": true, "search": true,
	"search_code": true, "search_files": true, "find": true, "find_files": true,
}

// isLocalReadAction reports canonical effect actions that only read local files or inspect
// repository state. git:branch is deliberately absent (it also creates and deletes branches).
func isLocalReadAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "fs:read", "fs:file:read", "fs:dir:read", "git:inspect:read",
		"git:status", "git:log", "git:diff", "git:show":
		return true
	}
	return false
}

// IsToolDiscoveryCall reports a call that only loads tool definitions into the agent. It needs no
// grant unless the machine requires grants for reads. It authorizes nothing about calling the
// loaded tools, which are checked only to the extent the hook checks them.
func IsToolDiscoveryCall(toolName, target string) bool {
	if strictReadsForced() || (ReadExemptProvider != nil && !ReadExemptProvider()) {
		return false
	}
	return strings.TrimSpace(target) == "" && strings.EqualFold(strings.TrimSpace(toolName), "ToolSearch")
}

// harnessOnlyTools change only what the agent's own window shows or what text it has loaded. Anything
// they lead to is a separate tool call, checked on its own. Exact names: a new tool is checked until listed.
var harnessOnlyTools = map[string]bool{
	"skill": true, "askuserquestion": true, "todowrite": true,
	"taskcreate": true, "taskupdate": true, "tasklist": true, "taskget": true,
	"mcp__ccd_turn__update_plan": true, "mcp__ccd_turn__wrap_up": true,
	// Starting a subagent: every tool it uses is checked on its own.
	"agent": true, "task": true, "subagent": true, "search_code_subagent": true,
	"invoke_subagent": true, "run_subagent": true, "runsubagent": true,
	// Claude Code plan mode and reading output of its own background work.
	"enterplanmode": true, "exitplanmode": true, "taskoutput": true, "bashoutput": true,
	// Withdraws a task card the agent itself proposed.
	"mcp__ccd_session__dismiss_task": true,
	// Reads the developer's terminal panel, so they need not paste it. It runs and types nothing.
	"mcp__terminal__read_terminal": true, "mcp__terminal__list_terminal_tabs": true,
}

// IsHarnessOnlyToolCall reports a call with no file, process or network effect, so no permit applies.
// Like tool discovery, it needs one when the machine requires grants for reads.
func IsHarnessOnlyToolCall(toolName, target string) bool {
	if strictReadsForced() || (ReadExemptProvider != nil && !ReadExemptProvider()) {
		return false
	}
	return strings.TrimSpace(target) == "" && harnessOnlyTools[strings.ToLower(strings.TrimSpace(toolName))]
}

// IsLocalReadOnlyCommand reports whether a shell command's EVERY effect is a plain local read
// inside the workspace, so it needs no task grant (the same reasoning as Read/Glob/Grep). It is
// conservative on purpose: any output redirection, any non-read effect, any target outside the
// workspace or in a credential store makes it false, and a mixed command needs a grant covering
// all of its effects.
func IsLocalReadOnlyCommand(command, executable, args, workspaceRoot string, shell ...string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BAP_ZSP_STRICT_READS"))) {
	case "1", "true", "on", "yes":
		return false
	}
	if ReadExemptProvider != nil && !ReadExemptProvider() {
		return false
	}
	if strings.TrimSpace(command) == "" || strings.Contains(command, ">") {
		return false
	}
	checks := ResolveZSPCommandChecks(command, executable, args, "", "", workspaceRoot, shell...)
	if len(checks) == 0 {
		return false
	}
	for _, c := range checks {
		if c.EscapesWorkspace || !isLocalReadAction(c.Action) {
			return false
		}
		res := strings.TrimPrefix(c.CanonicalResource, "file://")
		if isCredentialStorePath(res) || IsFilesystemRootTarget(res) {
			return false
		}
	}
	return true
}

// IsWorkspaceReadOnlyToolCall reports whether a native tool call is plain read-only
// inspection of the project (Read, Glob, Grep, directory listing, ...), so a developer's
// agent can review their own code without first minting a task grant.
//
// It is deliberately narrow. It is false (grant or override still required) for:
//   - any mutating tool (Edit, Write, delete, patch, shell commands);
//   - targets outside the workspace, except one file in a sibling project or dependency cache;
//   - credential stores (.env, .aws, .ssh, private keys), which stay hard-denied.
//
// Set BAP_ZSP_STRICT_READS=1 to require grants for reads as well.
func IsWorkspaceReadOnlyToolCall(toolName, target, workspaceRoot string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BAP_ZSP_STRICT_READS"))) {
	case "1", "true", "on", "yes":
		return false
	}
	// The control plane owns this setting (signed, per asset). If it says reads need grants,
	// or the signed rules cannot be verified, nothing is exempt.
	if ReadExemptProvider != nil && !ReadExemptProvider() {
		return false
	}
	if !readOnlyInspectionTools[strings.ToLower(strings.TrimSpace(toolName))] {
		return false
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return true // search/list tools default to the workspace
	}
	canonical := ResolveCanonicalPath(target, workspaceRoot)
	if canonical == "" {
		canonical = target
	}
	if IsFilesystemRootTarget(target) || IsFilesystemRootTarget(canonical) {
		return false
	}
	if isCredentialStorePath(canonical) || isCredentialStorePath(target) {
		return false
	}
	if !IsPathOutsideWorkspaceCanonical(workspaceRoot, canonical) {
		return true
	}
	return fileReadTools[strings.ToLower(strings.TrimSpace(toolName))] && isSharedDependencyFile(canonical, workspaceRoot)
}

// fileReadTools return one named file. Search tools are left out: outside the workspace they would
// print whatever a folder holds.
var fileReadTools = map[string]bool{
	"read": true, "view": true, "read_file": true, "view_file": true, "show_file": true, "get_file": true,
}

// dependencyCaches hold downloaded artifacts, under the home directory. The settings files beside
// them can hold passwords, so only the artifact folders are listed.
var dependencyCaches = []string{
	".m2/repository", ".gradle/caches", "go/pkg/mod", ".cargo/registry/src", ".nuget/packages",
}

// keyFileRe matches names that usually hold a private key or password and that LooksLikeCredentialPath
// does not list.
var keyFileRe = regexp.MustCompile(`(?i)\.(key|pem|p12|pfx|p8|jks|keystore|ppk|kdbx|tfstate|tfvars)$|(credentials?|secrets?)[^/\\]*\.(json|ya?ml|properties|toml|xml|txt|ini)$`)

// isSharedDependencyFile reports a file in a sibling project or a dependency cache. There are no
// siblings when the workspace sits directly in the home directory or a drive root.
func isSharedDependencyFile(file, workspaceRoot string) bool {
	if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() || LooksLikeCredentialPath(file) || keyFileRe.MatchString(file) {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	home = ResolveCanonicalPath(home, "")
	for _, cache := range dependencyCaches {
		if _, ok := pathBelow(filepath.Join(home, cache), file); ok {
			return true
		}
	}
	parent := filepath.Dir(ResolveCanonicalPath(workspaceRoot, ""))
	if _, holdsHome := pathBelow(parent, home); holdsHome || filepath.Dir(parent) == parent {
		return false
	}
	parts, ok := pathBelow(parent, file)
	if !ok || len(parts) < 2 {
		return false
	}
	// Dot folders and files (.git, .npmrc) are where tokens are kept.
	for _, part := range parts {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

// pathBelow splits path into its parts below dir, and reports whether it is dir or inside it.
func pathBelow(dir, path string) ([]string, bool) {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return nil, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return parts, parts[0] != ".."
}
