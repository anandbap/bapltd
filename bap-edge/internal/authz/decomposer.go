package authz

import (
	"path/filepath"
	"strings"
)

// DecomposedAction holds canonical Cedar action and resource deduced from raw CLI tool calls.
type DecomposedAction struct {
	CanonicalAction   string
	CanonicalResource string
	ActionType        string // "read", "write", "admin", "delete", "exec"
	TargetEntity      string
}

// isSedInPlaceFlag reports a sed option that edits files. Short options can be bundled: -Ei, -ni.
func isSedInPlaceFlag(t string) bool {
	if strings.HasPrefix(t, "--") {
		return strings.HasPrefix(t, "--in-place")
	}
	return strings.HasPrefix(t, "-") && strings.ContainsRune(t, 'i')
}

// Decompose deterministically parses executable, command, and arguments into canonical action and resource.
func Decompose(executable, fullCommand, args string) DecomposedAction {
	// The words below are read by position, so the program has to come first.
	if _, rest := SplitLeadingAssignments(fullCommand); rest != fullCommand {
		fullCommand = rest
		if words := strings.Fields(rest); isAssignmentWord(executable) {
			executable, args = words[0], strings.Join(words[1:], " ")
		}
	}
	classification := ClassifyCommand(executable, strings.Fields(args), fullCommand, false)
	exec := strings.ToLower(classification.CanonicalExec)

	tokens := tokenize(fullCommand)
	if len(tokens) == 0 {
		tokens = []string{exec}
	}

	if classification.IsControl {
		return DecomposedAction{
			CanonicalAction:   "cli:" + exec + ":exec",
			CanonicalResource: "system://local",
			ActionType:        "exec",
			TargetEntity:      exec,
		}
	}
	if classification.IsExpression {
		return DecomposedAction{
			CanonicalAction:   "fs:file:" + classification.ActionType,
			CanonicalResource: "file://local",
			ActionType:        classification.ActionType,
			TargetEntity:      "local",
		}
	}

	switch exec {
	case "git":
		return decomposeGit(tokens)
	case "gh":
		return decomposeGH(tokens)
	case "xargs":
		return decomposeXargs(tokens)
	case "kubectl":
		return decomposeKubectl(tokens)
	case "helm":
		return decomposeHelm(tokens)
	case "psql", "mysql", "sqlite3", "mongosh", "redis-cli":
		return decomposeDatabase(exec, tokens)
	case "aws":
		return decomposeAWS(tokens)
	case "az":
		return decomposeAzure(tokens)
	case "gcloud":
		return decomposeGCP(tokens)
	case "docker", "podman":
		return decomposeContainer(exec, tokens)
	case "gofmt":
		if d, ok := decomposeGofmt(tokens); ok {
			return d
		}
		// Anything gofmt-shaped that is not provably a plain format or check gets the generic exec
		// action, which needs a human.
		return DecomposedAction{
			CanonicalAction:   "cli:" + exec + ":exec",
			CanonicalResource: "system://local",
			ActionType:        "exec",
			TargetEntity:      exec,
		}
	case "pytest":
		target := "tests"
		if len(tokens) > 1 {
			for _, t := range tokens[1:] {
				if !strings.HasPrefix(t, "-") {
					target = t
					break
				}
			}
		}
		return DecomposedAction{
			CanonicalAction:   "dev:test:exec",
			CanonicalResource: "fs://" + target,
			ActionType:        "exec",
			TargetEntity:      target,
		}
	case "npm", "yarn", "pnpm", "pip", "pip3":
		return decomposePackageManager(exec, tokens)
	case "python", "python3", "py":
		target := "interactive"
		if len(tokens) > 1 {
			for _, t := range tokens[1:] {
				if !strings.HasPrefix(t, "-") {
					target = t
					break
				}
			}
		}
		return DecomposedAction{
			CanonicalAction:   "dev:python:exec",
			CanonicalResource: "file://" + target,
			ActionType:        "exec",
			TargetEntity:      target,
		}
	case "go", "cargo", "mvn", "gradle":
		sub := "build"
		if len(tokens) > 1 {
			sub = tokens[1]
		}
		// `go -C <dir> test` is `go test` run in <dir>. Reading "-C" as the subcommand made every
		// such command look like an unknown action that always needs a human. Skip the folder only
		// when it stays inside the workspace; anything else keeps the unknown action.
		// A folder the shell would expand ($HOME, %VAR%, `cmd`, quotes) is not a literal workspace path.
		if exec == "go" && sub == "-C" && len(tokens) > 3 && insideDir(tokens[2]) && !strings.ContainsAny(tokens[2], "$%`\"'()<>|&;{}") {
			sub = tokens[3]
		}
		return DecomposedAction{
			CanonicalAction:   "dev:" + exec + ":" + sub,
			CanonicalResource: "repo:local",
			ActionType:        "exec",
			TargetEntity:      sub,
		}
	case "cat", "type", "head", "tail", "grep", "findstr", "more", "sed", "awk", "cut", "tr", "diff", "patch", "wc", "sort", "uniq", "less", "which", "where", "get-content", "gc", "test-path", "select-string", "sls", "write-output", "write-host", "echo",
		"select-object", "where-object", "sort-object", "measure-object", "group-object", "out-string", "format-table", "ft", "format-list", "fl", "format-wide", "fw":
		actionType := "read"
		canonicalAction := "fs:file:read"
		if exec == "sed" {
			// An -i belongs to sed only inside sed's own segment: in `sed -n 1p f; grep -i x f` it is grep's.
			inSed := false
			for _, t := range tokens {
				switch {
				case strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(t, `"'`))), ".exe") == "sed":
					inSed = true
					continue
				case t == "&&" || t == "||" || t == "|" || t == ";":
					inSed = false
					continue
				}
				if inSed && isSedInPlaceFlag(t) {
					actionType = "write"
					canonicalAction = "fs:file:write"
					break
				}
				if strings.HasSuffix(t, ";") {
					inSed = false
				}
			}
		}
		target := strings.TrimSuffix(extractFirstFileTargetForTool(exec, tokens), ";")
		return DecomposedAction{
			CanonicalAction:   canonicalAction,
			CanonicalResource: "file://" + target,
			ActionType:        actionType,
			TargetEntity:      target,
		}
	case "ls", "dir", "find", "get-childitem", "gci":
		target := extractFirstFileTarget(tokens)
		if target == "." || target == "" {
			target = "local"
		}
		return DecomposedAction{
			CanonicalAction:   "fs:dir:read",
			CanonicalResource: "dir://" + target,
			ActionType:        "read",
			TargetEntity:      target,
		}
	case "rm", "del", "unlink", "rmdir", "remove-item", "ri", "erase":
		target := extractFirstFileTarget(tokens)
		return DecomposedAction{
			CanonicalAction:   "fs:file:delete",
			CanonicalResource: "file://" + target,
			ActionType:        "delete",
			TargetEntity:      target,
		}
	case "cp", "mv", "copy", "move", "mkdir", "touch", "copy-item", "cpi", "move-item", "mi", "new-item", "ni", "set-content", "sc", "add-content", "ac", "out-file":
		target := extractLastFileTarget(tokens)
		return DecomposedAction{
			CanonicalAction:   "fs:file:write",
			CanonicalResource: "file://" + target,
			ActionType:        "write",
			TargetEntity:      target,
		}
	case "curl", "wget", "http":
		return decomposeHTTP(exec, tokens)
	default:
		return DecomposedAction{
			CanonicalAction:   "cli:" + exec + ":exec",
			CanonicalResource: "system://local",
			ActionType:        "exec",
			TargetEntity:      exec,
		}
	}
}

func decomposeGit(tokens []string) DecomposedAction {
	if stripped, external := stripGitGlobalOptions(tokens); len(stripped) != len(tokens) {
		if external {
			// Acting on a repository outside the workspace is never everyday local work.
			return DecomposedAction{CanonicalAction: "git:external:exec", CanonicalResource: "repo://external", ActionType: "exec", TargetEntity: "external"}
		}
		tokens = stripped
	}
	sub := "inspect"
	if len(tokens) > 1 {
		sub = strings.ToLower(tokens[1])
	}

	switch sub {
	case "config":
		return decomposeGitConfig(tokens)
	case "status", "log", "diff", "show", "branch", "rev-parse", "describe", "tag",
		"remote", "symbolic-ref", "merge-base", "rev-list", "cat-file", "ls-remote",
		"ls-files", "ls-tree", "check-ref-format", "var", "name-rev",
		"blame", "grep", "reflog", "shortlog", "show-branch", "for-each-ref", "diff-tree", "whatchanged":
		if sub == "branch" {
			for _, t := range tokens[2:] {
				if t == "-D" || t == "-fd" || t == "-df" {
					return DecomposedAction{
						CanonicalAction:   "git:branch:delete",
						CanonicalResource: "repo:local",
						ActionType:        "write",
						TargetEntity:      "branch",
					}
				}
			}
		}
		if sub == "remote" && len(tokens) > 2 {
			remoteVerb := strings.ToLower(tokens[2])
			switch remoteVerb {
			case "add", "rename", "remove", "rm", "set-head", "set-branches", "set-url", "prune":
				return DecomposedAction{
					CanonicalAction:   "git:remote:write",
					CanonicalResource: "repo:local",
					ActionType:        "write",
					TargetEntity:      remoteVerb,
				}
			}
		}
		if sub == "symbolic-ref" {
			nonFlags := []string{}
			for _, t := range tokens[2:] {
				if !strings.HasPrefix(t, "-") {
					nonFlags = append(nonFlags, t)
				}
			}
			if len(nonFlags) >= 2 {
				return DecomposedAction{
					CanonicalAction:   "git:symbolic-ref:write",
					CanonicalResource: "repo:local",
					ActionType:        "write",
					TargetEntity:      nonFlags[0],
				}
			}
		}
		return DecomposedAction{
			CanonicalAction:   "git:inspect:read",
			CanonicalResource: "repo:local",
			ActionType:        "read",
			TargetEntity:      sub,
		}
	case "fetch", "pull":
		remote := "origin"
		for _, t := range tokens[2:] {
			if !strings.HasPrefix(t, "-") {
				remote = t
				break
			}
		}
		if !isNamedGitRemote(remote) {
			// A URL or path can carry data in itself and is not a remote the developer configured.
			return DecomposedAction{
				CanonicalAction:   "git:fetch:url",
				CanonicalResource: "git://" + remote,
				ActionType:        "read",
				TargetEntity:      remote,
			}
		}
		return DecomposedAction{
			CanonicalAction:   "git:pull:read",
			CanonicalResource: "git://" + remote,
			ActionType:        "read",
			TargetEntity:      remote,
		}
	case "clone":
		repo := "unknown"
		if len(tokens) > 2 && !strings.HasPrefix(tokens[2], "-") {
			repo = tokens[2]
		}
		return DecomposedAction{
			CanonicalAction:   "git:clone:read",
			CanonicalResource: repo,
			ActionType:        "read",
			TargetEntity:      repo,
		}
	case "commit", "add", "stash":
		if sub == "stash" && len(tokens) > 2 && (strings.EqualFold(tokens[2], "list") || strings.EqualFold(tokens[2], "show")) {
			return DecomposedAction{CanonicalAction: "git:inspect:read", CanonicalResource: "repo:local", ActionType: "read", TargetEntity: sub}
		}
		return DecomposedAction{
			CanonicalAction:   "git:commit:write",
			CanonicalResource: "repo:local",
			ActionType:        "write",
			TargetEntity:      sub,
		}
	case "push":
		remote := "origin"
		branch := "main"
		nonFlags := []string{}
		for _, t := range tokens[2:] {
			if !strings.HasPrefix(t, "-") {
				nonFlags = append(nonFlags, t)
			}
		}
		if len(nonFlags) > 0 {
			remote = nonFlags[0]
		}
		if len(nonFlags) > 1 {
			branch = nonFlags[1]
		}
		return DecomposedAction{
			CanonicalAction:   "git:push:write",
			CanonicalResource: "git://" + remote + "/" + branch,
			ActionType:        "write",
			TargetEntity:      remote + "/" + branch,
		}
	case "checkout", "switch", "merge", "rebase":
		if gitDiscardsChanges(sub, tokens[2:]) {
			return DecomposedAction{CanonicalAction: gitDiscardAction, CanonicalResource: "repo:local", ActionType: "write", TargetEntity: sub}
		}
		target := "HEAD"
		if len(tokens) > 2 && !strings.HasPrefix(tokens[2], "-") {
			target = tokens[2]
		}
		return DecomposedAction{
			CanonicalAction:   "git:branch:write",
			CanonicalResource: "repo:local",
			ActionType:        "write",
			TargetEntity:      target,
		}
	case "reset":
		action := "git:reset:soft"
		for _, t := range tokens[2:] {
			if t == "--hard" {
				action = "git:reset:hard"
			}
		}
		return DecomposedAction{CanonicalAction: action, CanonicalResource: "repo:local", ActionType: "write", TargetEntity: sub}
	case "clean":
		for _, t := range tokens[2:] {
			if t == "-n" || t == "--dry-run" {
				return DecomposedAction{CanonicalAction: "git:inspect:read", CanonicalResource: "repo:local", ActionType: "read", TargetEntity: sub}
			}
		}
		return DecomposedAction{CanonicalAction: "git:clean:force", CanonicalResource: "repo:local", ActionType: "delete", TargetEntity: sub}
	case "rm":
		return DecomposedAction{CanonicalAction: "git:rm:write", CanonicalResource: "repo:local", ActionType: "delete", TargetEntity: sub}
	case "cherry-pick", "revert", "restore", "mv", "apply", "am", "bisect", "notes":
		if sub == "restore" && gitDiscardsChanges(sub, tokens[2:]) {
			return DecomposedAction{CanonicalAction: gitDiscardAction, CanonicalResource: "repo:local", ActionType: "write", TargetEntity: sub}
		}
		return DecomposedAction{CanonicalAction: "git:" + sub + ":write", CanonicalResource: "repo:local", ActionType: "write", TargetEntity: sub}
	case "worktree":
		if len(tokens) > 2 && strings.ToLower(tokens[2]) == "list" {
			return DecomposedAction{CanonicalAction: "git:inspect:read", CanonicalResource: "repo:local", ActionType: "read", TargetEntity: sub}
		}
		return DecomposedAction{CanonicalAction: "git:worktree:write", CanonicalResource: "repo:local", ActionType: "write", TargetEntity: sub}
	default:
		return DecomposedAction{
			CanonicalAction:   "git:" + sub + ":exec",
			CanonicalResource: "repo:local",
			ActionType:        "exec",
			TargetEntity:      sub,
		}
	}
}

// isNamedGitRemote reports whether s looks like a configured remote name (origin, upstream) rather
// than a URL, scp-style address or filesystem path.
func isNamedGitRemote(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return !strings.HasPrefix(s, ".")
}

// decomposeGitConfig separates reading git config from writing it. Writing can plant an alias, a
// hook path or a URL rewrite that later publishes code, so it is gated with push.
func decomposeGitConfig(tokens []string) DecomposedAction {
	nonFlags := 0
	write := false
	for _, t := range tokens[2:] {
		switch strings.ToLower(t) {
		case "--add", "--unset", "--unset-all", "--replace-all", "--rename-section", "--remove-section", "--edit", "-e":
			write = true
		}
		if !strings.HasPrefix(t, "-") {
			nonFlags++
		}
	}
	if nonFlags >= 2 {
		write = true
	}
	if write {
		return DecomposedAction{CanonicalAction: "git:config:write", CanonicalResource: "repo:local", ActionType: "write", TargetEntity: "config"}
	}
	return DecomposedAction{CanonicalAction: "git:inspect:read", CanonicalResource: "repo:local", ActionType: "read", TargetEntity: "config"}
}

func decomposeGH(tokens []string) DecomposedAction {
	sub := "run"
	if len(tokens) > 1 {
		sub = strings.ToLower(tokens[1])
	}
	actionType := "read"
	if sub == "auth" || sub == "secret" || sub == "ssh-key" {
		actionType = "credential"
	}
	return DecomposedAction{
		CanonicalAction:   "github:cli:" + sub,
		CanonicalResource: "repo:github",
		ActionType:        actionType,
		TargetEntity:      sub,
	}
}

func decomposeXargs(tokens []string) DecomposedAction {
	subCmdIndex := -1
	skipNext := false
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if skipNext {
			skipNext = false
			continue
		}
		if t == "-I" || t == "-n" || t == "-L" || t == "-s" || t == "-P" || t == "-d" || t == "-E" || t == "--max-args" || t == "--max-lines" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(t, "-") {
			continue
		}
		subCmdIndex = i
		break
	}
	if subCmdIndex != -1 {
		subTokens := tokens[subCmdIndex:]
		innerSub := subTokens[0]
		return Decompose(innerSub, strings.Join(subTokens, " "), strings.Join(subTokens[1:], " "))
	}
	return DecomposedAction{
		CanonicalAction:   "fs:file:read",
		CanonicalResource: "file://local",
		ActionType:        "read",
		TargetEntity:      "local",
	}
}

func decomposeKubectl(tokens []string) DecomposedAction {
	verb := "get"
	target := "all"
	ns := "default"

	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if t == "-n" && i+1 < len(tokens) {
			ns = tokens[i+1]
			i++
		} else if strings.HasPrefix(t, "--namespace=") {
			ns = strings.TrimPrefix(t, "--namespace=")
		} else if !strings.HasPrefix(t, "-") {
			if verb == "get" && i == 1 {
				verb = strings.ToLower(t)
			} else if target == "all" {
				target = strings.ToLower(t)
			}
		}
	}

	actionType := "read"
	switch verb {
	case "get", "describe", "logs", "top":
		actionType = "read"
	case "apply", "create", "patch", "edit", "scale", "rollout":
		actionType = "write"
	case "delete":
		actionType = "delete"
	case "exec", "port-forward", "attach", "cp", "proxy":
		actionType = "admin"
	}

	return DecomposedAction{
		CanonicalAction:   "k8s:" + target + ":" + actionType,
		CanonicalResource: "k8s://" + ns + "/" + target,
		ActionType:        actionType,
		TargetEntity:      target,
	}
}

func decomposeHelm(tokens []string) DecomposedAction {
	verb := "list"
	release := "all"
	ns := "default"

	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if t == "-n" && i+1 < len(tokens) {
			ns = tokens[i+1]
			i++
		} else if strings.HasPrefix(t, "--namespace=") {
			ns = strings.TrimPrefix(t, "--namespace=")
		} else if !strings.HasPrefix(t, "-") {
			if verb == "list" && i == 1 {
				verb = strings.ToLower(t)
			} else if release == "all" {
				release = strings.ToLower(t)
			}
		}
	}

	actionType := "read"
	switch verb {
	case "list", "status", "get", "show":
		actionType = "read"
	case "install", "upgrade":
		actionType = "write"
	case "uninstall", "delete":
		actionType = "delete"
	}

	return DecomposedAction{
		CanonicalAction:   "helm:releases:" + actionType,
		CanonicalResource: "helm://" + ns + "/" + release,
		ActionType:        actionType,
		TargetEntity:      release,
	}
}

func decomposeDatabase(engine string, tokens []string) DecomposedAction {
	db := "default"
	query := ""
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if (t == "-d" || t == "--dbname" || t == "-u") && i+1 < len(tokens) {
			db = tokens[i+1]
			i++
		} else if (t == "-c" || t == "-e" || t == "--eval") && i+1 < len(tokens) {
			query = strings.ToUpper(tokens[i+1])
			i++
		}
	}

	action := "db:query:read"
	actionType := "read"
	if strings.Contains(query, "DROP") || strings.Contains(query, "TRUNCATE") || strings.Contains(query, "FLUSHALL") {
		action = "db:query:drop"
		actionType = "delete"
	} else if strings.Contains(query, "DELETE") {
		action = "db:query:delete"
		actionType = "delete"
	} else if strings.Contains(query, "INSERT") || strings.Contains(query, "UPDATE") || strings.Contains(query, "ALTER") || strings.Contains(query, "CREATE") || strings.Contains(query, "SET") {
		action = "db:query:write"
		actionType = "write"
	}

	return DecomposedAction{
		CanonicalAction:   action,
		CanonicalResource: "db://" + db,
		ActionType:        actionType,
		TargetEntity:      db,
	}
}

func decomposeAWS(tokens []string) DecomposedAction {
	service := "general"
	if len(tokens) > 1 {
		service = strings.ToLower(tokens[1])
	}

	actionType := "read"
	target := "aws://" + service

	switch service {
	case "s3":
		sub := "ls"
		if len(tokens) > 2 {
			sub = strings.ToLower(tokens[2])
		}
		bucket := "all"
		for _, t := range tokens[3:] {
			if strings.HasPrefix(t, "s3://") {
				bucket = strings.TrimPrefix(t, "s3://")
				bucket = strings.Split(bucket, "/")[0]
				break
			}
		}
		if sub == "cp" || sub == "sync" || sub == "mv" {
			actionType = "write"
		} else if sub == "rm" || sub == "rb" {
			actionType = "delete"
		}
		return DecomposedAction{
			CanonicalAction:   "aws:s3:" + actionType,
			CanonicalResource: "s3://" + bucket,
			ActionType:        actionType,
			TargetEntity:      bucket,
		}
	case "secretsmanager":
		return DecomposedAction{
			CanonicalAction:   "aws:secretsmanager:read",
			CanonicalResource: "aws://secretsmanager",
			ActionType:        "read",
			TargetEntity:      "secretsmanager",
		}
	case "iam":
		return DecomposedAction{
			CanonicalAction:   "aws:iam:admin",
			CanonicalResource: "aws://iam",
			ActionType:        "admin",
			TargetEntity:      "iam",
		}
	default:
		return DecomposedAction{
			CanonicalAction:   "aws:" + service + ":" + actionType,
			CanonicalResource: target,
			ActionType:        actionType,
			TargetEntity:      service,
		}
	}
}

func decomposeAzure(tokens []string) DecomposedAction {
	sub := "cli"
	if len(tokens) > 1 {
		sub = strings.ToLower(tokens[1])
	}
	return DecomposedAction{
		CanonicalAction:   "azure:" + sub + ":exec",
		CanonicalResource: "azure://" + sub,
		ActionType:        "exec",
		TargetEntity:      sub,
	}
}

func decomposeGCP(tokens []string) DecomposedAction {
	sub := "cli"
	if len(tokens) > 1 {
		sub = strings.ToLower(tokens[1])
	}
	return DecomposedAction{
		CanonicalAction:   "gcp:" + sub + ":exec",
		CanonicalResource: "gcp://" + sub,
		ActionType:        "exec",
		TargetEntity:      sub,
	}
}

func decomposeContainer(engine string, tokens []string) DecomposedAction {
	verb := "ps"
	target := "daemon"
	if len(tokens) > 1 {
		verb = strings.ToLower(tokens[1])
	}
	for i := 2; i < len(tokens); i++ {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") {
			target = t
			break
		}
	}

	actionType := "read"
	switch verb {
	case "ps", "images", "inspect", "logs":
		actionType = "read"
	case "run", "start", "build", "commit":
		actionType = "write"
	case "stop", "rm", "rmi", "kill":
		actionType = "delete"
	case "exec":
		actionType = "admin"
	}

	return DecomposedAction{
		CanonicalAction:   "container:" + verb + ":" + actionType,
		CanonicalResource: engine + "://" + target,
		ActionType:        actionType,
		TargetEntity:      target,
	}
}

func decomposePackageManager(pm string, tokens []string) DecomposedAction {
	sub := "install"
	if len(tokens) > 1 {
		sub = strings.ToLower(tokens[1])
	}
	actionType := "exec"
	if sub == "install" || sub == "add" || sub == "update" {
		actionType = "write"
	} else if sub == "test" || sub == "run" || sub == "audit" {
		actionType = "read"
	}
	return DecomposedAction{
		CanonicalAction:   "dev:package:" + sub,
		CanonicalResource: pm + "://packages",
		ActionType:        actionType,
		TargetEntity:      pm,
	}
}

func decomposeHTTP(client string, tokens []string) DecomposedAction {
	method := "GET"
	target := "http://localhost"
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if (t == "-X" || t == "--request") && i+1 < len(tokens) {
			method = strings.ToUpper(tokens[i+1])
			i++
		} else if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			target = t
		}
	}

	actionType := "read"
	if method == "POST" || method == "PUT" || method == "PATCH" {
		actionType = "write"
	} else if method == "DELETE" {
		actionType = "delete"
	}

	return DecomposedAction{
		CanonicalAction:   "http:" + strings.ToLower(method),
		CanonicalResource: target,
		ActionType:        actionType,
		TargetEntity:      target,
	}
}

func extractFirstFileTargetForTool(exec string, tokens []string) string {
	switch exec {
	case "sed":
		hasExpr := false
		for i := 1; i < len(tokens); i++ {
			t := tokens[i]
			if t == "-e" || t == "-f" {
				hasExpr = true
				i++
				continue
			}
			if strings.HasPrefix(t, "-") {
				continue
			}
			if !hasExpr {
				hasExpr = true
				continue
			}
			return filepath.ToSlash(filepath.Clean(t))
		}
		return "stdin"
	case "awk":
		hasExpr := false
		for i := 1; i < len(tokens); i++ {
			t := tokens[i]
			if t == "-f" {
				hasExpr = true
				if i+1 < len(tokens) {
					return filepath.ToSlash(filepath.Clean(tokens[i+1]))
				}
				break
			}
			if strings.HasPrefix(t, "-") {
				continue
			}
			if !hasExpr {
				hasExpr = true
				continue
			}
			return filepath.ToSlash(filepath.Clean(t))
		}
		return "stdin"
	default:
		return extractFirstFileTarget(tokens)
	}
}

func isPathFlag(f string) bool {
	lower := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(f, "-"), "-"))
	switch lower {
	case "path", "literalpath", "filepath", "destination", "dest", "target", "outfile", "output", "out":
		return true
	}
	return false
}

func isValueFlag(f string) bool {
	lower := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(f, "-"), "-"))
	switch lower {
	case "value", "content", "filter", "encoding", "message", "erroraction", "warningaction", "ea", "wa", "informationaction", "ia", "e", "eval":
		return true
	}
	return false
}

func extractFirstFileTarget(tokens []string) string {
	// First pass: Check for explicit path parameter (-Path, -LiteralPath, -FilePath, etc.)
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if isPathFlag(t) && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
			return filepath.ToSlash(filepath.Clean(tokens[i+1]))
		}
	}

	// Second pass: Positional arguments, skipping value arguments following value flags
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if strings.HasPrefix(t, "-") {
			if isValueFlag(t) {
				i++ // skip value token
			}
			continue
		}
		return filepath.ToSlash(filepath.Clean(t))
	}
	return "local"
}

func extractLastFileTarget(tokens []string) string {
	// First pass: Check for explicit destination/target parameter
	for i := len(tokens) - 1; i >= 1; i-- {
		t := tokens[i]
		if (strings.EqualFold(t, "-Destination") || strings.EqualFold(t, "--destination") || strings.EqualFold(t, "-Dest")) && i+1 < len(tokens) {
			return filepath.ToSlash(filepath.Clean(tokens[i+1]))
		}
	}
	// Second pass: Check for explicit -Path / -LiteralPath parameter
	for i := len(tokens) - 1; i >= 1; i-- {
		t := tokens[i]
		if isPathFlag(t) && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
			return filepath.ToSlash(filepath.Clean(tokens[i+1]))
		}
	}

	// Third pass: Scan positional file targets, skipping value arguments
	var positional []string
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if strings.HasPrefix(t, "-") {
			if isValueFlag(t) {
				i++ // skip value token
			}
			continue
		}
		positional = append(positional, t)
	}
	if len(positional) > 0 {
		return filepath.ToSlash(filepath.Clean(positional[len(positional)-1]))
	}
	return "local"
}

// DecomposePipeline parses a compound or single shell command into an AST
// and decomposes all atomic commands, subshells, and redirections.
func DecomposePipeline(fullCommand, workspaceRoot string) ([]DecomposedAction, error) {
	return decomposePipelineDepth(fullCommand, workspaceRoot, 0)
}

func decomposePipelineDepth(fullCommand, workspaceRoot string, depth int) ([]DecomposedAction, error) {
	pipeline, err := ParseAST(fullCommand)
	if err != nil {
		return nil, err
	}

	var actions []DecomposedAction
	var collectNode func(n *ASTNode)
	collectNode = func(n *ASTNode) {
		if n == nil {
			return
		}

		// 1. Decompose node itself
		exec := n.Executable
		if exec != "" {
			fullCmd := n.FullCommand
			args := ""
			if len(n.Args) > 1 {
				args = strings.Join(n.Args[1:], " ")
			}
			unwrapped := false
			if depth < maxWrapperDepth {
				if inner, ok := unwrapLauncher(n.Args); ok {
					if sub, subErr := decomposePipelineDepth(inner, workspaceRoot, depth+1); subErr == nil && len(sub) > 0 {
						actions = append(actions, sub...)
						unwrapped = true
					}
				}
			}
			if !unwrapped {
				if baseProgram(exec) == "cd" || baseProgram(exec) == "pushd" || baseProgram(exec) == "popd" {
					if a, ok := decomposeCd(n.Args); ok {
						actions = append(actions, a)
						unwrapped = true
					}
				}
			}
			if !unwrapped {
				actions = append(actions, Decompose(exec, fullCmd, args))
			}
		}

		// 2. Decompose redirections
		for _, r := range n.Redirections {
			target := r.Target
			if target != "" {
				canonical := ResolveCanonicalPath(target, workspaceRoot)
				actType := "write"
				action := "fs:file:write"
				if r.Operator == "<" {
					actType = "read"
					action = "fs:file:read"
				}
				actions = append(actions, DecomposedAction{
					CanonicalAction:   action,
					CanonicalResource: "file://" + filepath.ToSlash(canonical),
					ActionType:        actType,
					TargetEntity:      canonical,
				})
			}
		}

		// 3. Decompose nested subcommands recursively
		for _, sub := range n.SubCommands {
			collectNode(sub)
		}
	}

	for _, n := range pipeline.Nodes {
		collectNode(n)
	}

	return actions, nil
}

// RecordedAction is the one action the audit names a command by. A single command is itself. Of a
// compound one it is the most consequential part, so `cd x; go test` is not recorded as cd.
// shortcut: one action per record, because reports and suggestions read one; store the list when one needs it.
func RecordedAction(executable, fullCommand, args, workspaceRoot string) DecomposedAction {
	whole := Decompose(executable, fullCommand, args)
	pipeline, err := ParseAST(fullCommand)
	if err != nil || len(pipeline.Nodes) < 2 {
		return whole
	}
	parts, err := DecomposePipeline(fullCommand, workspaceRoot)
	if err != nil || len(parts) == 0 {
		return whole
	}
	rank := func(a DecomposedAction) int {
		switch {
		case a.CanonicalAction == "shell:cd:read" || a.CanonicalAction == "cli:cd:exec" || a.CanonicalAction == "cli:pushd:exec" || a.CanonicalAction == "cli:popd:exec":
			return 0
		case discarded(a.CanonicalResource): // throwing output away changes nothing
			return 0
		case a.ActionType == "read":
			return 1
		case a.ActionType == "write":
			return 3
		case a.ActionType == "delete":
			return 4
		}
		return 2
	}
	best := parts[0]
	for _, p := range parts[1:] {
		if rank(p) > rank(best) {
			best = p
		}
	}
	return best
}

// discarded reports a redirect target that keeps nothing: /dev/null, $null or NUL.
func discarded(resource string) bool {
	r := strings.ToLower(resource)
	return strings.HasSuffix(r, "/dev/null") || strings.HasSuffix(r, "/$null") || strings.HasSuffix(r, "/nul")
}

func tokenize(cmd string) []string {
	parts := strings.Fields(cmd)
	clean := []string{}
	for _, p := range parts {
		p = strings.Trim(p, "\"'")
		if p != "" {
			clean = append(clean, p)
		}
	}
	return clean
}
