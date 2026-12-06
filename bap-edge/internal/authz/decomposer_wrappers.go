package authz

import (
	"path/filepath"
	"strings"
)

// Shell and launcher wrappers.
//
// `bash -c "git checkout main"` and `env FOO=1 git push` run exactly the commands inside them, but
// as written they look like one opaque interpreter run, which the policy has to treat as "can do
// anything" and send to a human. Unwrapping them lets the policy judge the real commands: the
// wrapper never loosens anything, because every command inside is classified on its own and the
// strictest decision wins. Anything that cannot be read with certainty keeps the wrapper action.

const maxWrapperDepth = 3

func baseProgram(s string) string {
	s = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "\\", "/")
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(s, ".exe")
}

// unwrapLauncher returns the command line a wrapper runs, when the wrapper is one of the forms below
// and nothing else about the invocation could change what runs:
//
//	bash|sh|zsh|dash|ksh [-l -i -e -u -x ...] -c "<script>"      (script is the last word)
//	pwsh|powershell [-NoProfile -NonInteractive ...] -Command|-c "<script>"
//	cmd /c <command line...>
//	env [-i] [NAME=value ...] <command...>, command <command...>, time/nohup <command...>
func unwrapLauncher(args []string) (string, bool) {
	if len(args) < 2 {
		return "", false
	}
	switch baseProgram(args[0]) {
	case "bash", "sh", "zsh", "dash", "ksh":
		for i := 1; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-c":
				if i == len(args)-2 {
					return args[i+1], true
				}
				return "", false // extra words become $0, $1...: leave to the policy as an opaque run
			case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 && strings.Trim(a[1:], "lieuxfp") == "":
				continue // -l -i -e -u -x -f -p and their combinations
			case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") && strings.Trim(a[1:len(a)-1], "lieuxfp") == "":
				if i == len(args)-2 { // -lc, -ec ...
					return args[i+1], true
				}
				return "", false
			default:
				return "", false // a script file or an option we do not understand
			}
		}
	case "pwsh", "powershell":
		for i := 1; i < len(args); i++ {
			switch strings.ToLower(args[i]) {
			case "-noprofile", "-noninteractive", "-nologo", "-executionpolicy:bypass", "-nop", "-noni":
				continue
			case "-executionpolicy", "-ep":
				i++
				continue
			case "-command", "-c":
				if i == len(args)-2 {
					return args[i+1], true
				}
				return "", false
			default:
				return "", false
			}
		}
	case "cmd":
		for i := 1; i < len(args); i++ {
			switch strings.ToLower(args[i]) {
			case "/d", "/q", "/s":
				continue
			case "/c":
				if i+1 < len(args) {
					return strings.Join(args[i+1:], " "), true
				}
			}
			return "", false
		}
	case "env":
		i := 1
		for i < len(args) && (args[i] == "-i" || isAssignmentWord(args[i])) {
			i++
		}
		if i < len(args) && !strings.HasPrefix(args[i], "-") {
			return strings.Join(args[i:], " "), true
		}
	case "command", "time", "nohup":
		if !strings.HasPrefix(args[1], "-") {
			return strings.Join(args[1:], " "), true
		}
	}
	return "", false
}

// decomposeCd treats a change of directory inside the workspace as inert. An absolute path, a
// parent reference or "~" keeps the generic classification, so leaving the workspace is still gated.
func decomposeCd(args []string) (DecomposedAction, bool) {
	if len(args) != 2 {
		return DecomposedAction{}, false
	}
	t := strings.Trim(args[1], "\"'")
	if t == "" || strings.HasPrefix(t, "-") || strings.HasPrefix(t, "~") || strings.Contains(t, "..") ||
		filepath.IsAbs(t) || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "\\") || strings.Contains(t, ":") || strings.Contains(t, "$") {
		return DecomposedAction{}, false
	}
	return DecomposedAction{CanonicalAction: "shell:cd:read", CanonicalResource: "workspace://current", ActionType: "read", TargetEntity: t}, true
}

// stripGitGlobalOptions removes options that only choose where git runs or how it prints. It reports
// whether the repository is somewhere other than the current directory's workspace.
func stripGitGlobalOptions(tokens []string) (out []string, external bool) {
	out = []string{tokens[0]}
	i := 1
	for i < len(tokens) {
		switch t := tokens[i]; {
		case t == "--no-pager" || t == "-P" || t == "--paginate" || t == "-p" || t == "--no-optional-locks" || t == "--no-replace-objects":
			i++
		case t == "-C" && i+1 < len(tokens):
			d := strings.Trim(tokens[i+1], "\"'")
			if d == "" || filepath.IsAbs(d) || strings.HasPrefix(d, "/") || strings.HasPrefix(d, "\\") || strings.HasPrefix(d, "~") ||
				strings.Contains(d, "..") || strings.Contains(d, ":") || strings.Contains(d, "$") {
				external = true
			}
			i += 2
		default:
			return append(out, tokens[i:]...), external
		}
	}
	return out, external
}
