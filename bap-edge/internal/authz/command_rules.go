package authz

// The owner's rules for what an agent may run while handoff is on: local git work and the project's
// own scripts run, a plain push asks for approval, and what rewrites or discards work is a person's.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	projectScriptAction = "dev:script:exec"
	gitPushAction       = "git:push:write"
)

var scriptRunners = map[string][]string{
	"python": {".py"}, "python3": {".py"}, "py": {".py"}, "node": {".js", ".mjs", ".cjs"},
	"ruby": {".rb"}, "perl": {".pl"}, "bash": {".sh"}, "sh": {".sh"},
}

var scriptFiles = []string{".sh", ".ps1", ".py", ".js", ".rb", ".pl", ".cmd", ".bat"}

// isProjectScript reports a script file inside the workspace, started with no option that could
// change what runs. BAP does not read the script: what it does is held by the file, network and
// gateway controls, not by this gate.
func isProjectScript(args []string, workspace string) bool {
	if len(args) == 0 || workspace == "" {
		return false
	}
	var script string
	var extensions []string
	program := args[0]
	switch name := strings.TrimSuffix(strings.ToLower(program), ".exe"); {
	case strings.ContainsAny(program, `/\`): // run by its path
		script, extensions = program, scriptFiles
	case (name == "pwsh" || name == "powershell") && len(args) > 2 && strings.EqualFold(args[1], "-File"):
		script, extensions = args[2], []string{".ps1"}
	case len(args) > 1:
		script, extensions = args[1], scriptRunners[name]
	}
	script = strings.Trim(script, "\"'")
	if script == "" || strings.HasPrefix(script, "-") || strings.ContainsAny(script, "$*?[%~") ||
		!slices.Contains(extensions, strings.ToLower(filepath.Ext(script))) {
		return false
	}
	path := ResolveCanonicalPath(script, workspace)
	inside, err := filepath.Rel(ResolveCanonicalPath(workspace, workspace), path)
	if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) ||
		strings.Contains("/"+strings.ToLower(filepath.ToSlash(inside)), "/.git/") {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// changesFolder reports a command that moves elsewhere first, so a script's name no longer says which
// file runs.
func changesFolder(nodes []*ASTNode) bool {
	for _, n := range nodes {
		switch baseProgram(n.Args[0]) {
		case "cd", "chdir", "pushd", "popd", "set-location", "sl", "push-location", "pop-location":
			return true
		}
	}
	return false
}

// personRuns reports a command that a person runs whatever the policy's tiers say, including one BAP
// cannot read.
func personRuns(command string) bool {
	pipe, err := ParseAST(SanitizeCommandForAnalysis(command))
	if err != nil || pipe == nil {
		return true
	}
	for _, node := range collectAtomicZSPNodes(pipe.Nodes) {
		if baseProgram(node.Args[0]) == "git" && gitNeedsAPerson(node.Args[1:]) {
			return true
		}
	}
	return false
}

// gitNeedsAPerson reads the arguments after "git".
func gitNeedsAPerson(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if (args[i] == "-c" || args[i] == "-C") && i+1 < len(args) {
			// A hooks folder of the caller's choosing is code that git runs.
			if args[i] == "-c" && strings.HasPrefix(strings.ToLower(strings.Trim(args[i+1], "\"'")), "core.hookspath") {
				return true
			}
			i++
		}
		i++
	}
	if i >= len(args) {
		return false
	}
	sub, rest := strings.ToLower(args[i]), args[i+1:]
	switch sub {
	case "reset":
		return true
	case "stash":
		return len(rest) == 0 || (rest[0] != "list" && rest[0] != "show")
	case "clean":
		return !slices.Contains(rest, "-n") && !slices.Contains(rest, "--dry-run")
	case "commit":
		return slices.Contains(rest, "--amend")
	case "push":
		return slices.ContainsFunc(rest, forcesPush)
	}
	return false
}

// forcesPush reports an argument that lets a push overwrite or remove what is on the remote.
func forcesPush(arg string) bool {
	arg = strings.Trim(arg, "\"'")
	switch {
	case strings.HasPrefix(arg, "--"):
		return strings.HasPrefix(arg, "--forc") || arg == "--delete" || arg == "--mirror" || arg == "--prune"
	case strings.HasPrefix(arg, "-"):
		return strings.ContainsAny(arg, "fd")
	}
	return strings.HasPrefix(arg, "+") || strings.HasPrefix(arg, ":")
}

// onlyAPushNeedsApproval reports a command whose one thing to approve is an ordinary push.
func onlyAPushNeedsApproval(checks []ZSPActionCheck, decision PolicyEvaluation) bool {
	if !slices.ContainsFunc(checks, func(c ZSPActionCheck) bool { return c.Action == gitPushAction }) {
		return false
	}
	return !slices.ContainsFunc(decision.NeedsApproval, func(d PairDecision) bool { return d.Action != gitPushAction })
}
