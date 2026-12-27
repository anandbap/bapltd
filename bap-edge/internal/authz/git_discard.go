package authz

import (
	"path"
	"strings"
	"unicode"
)

// gitDiscardAction is a checkout, switch or restore that throws away uncommitted changes.
const gitDiscardAction = "git:changes:discard"

// gitDiscardsChanges reads the arguments after the subcommand. Git accepts shortened long options,
// so those are matched by prefix.
//
// shortcut: `git checkout <name>` with no file extension or slash at the end is read as a branch,
// though it can name a file or folder; telling them apart needs to ask the repository.
func gitDiscardsChanges(sub string, args []string) bool {
	var paths []string
	staged, worktree, newBranch, forced, afterDashes := false, false, false, false, false
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], "\"'")
		switch {
		case strings.ContainsAny(a, "<>"): // a redirect is not an argument
			if strings.HasSuffix(a, ">") || strings.HasSuffix(a, "<") {
				i++
			}
		case afterDashes:
			return true // `checkout -- <path>`
		case a == "--":
			if sub != "restore" {
				afterDashes = true
			}
		case strings.HasPrefix(a, "--"):
			switch {
			case strings.HasPrefix(a, "--stag"):
				staged = true
			case strings.HasPrefix(a, "--w"):
				worktree = true
			case strings.HasPrefix(a, "--forc"), strings.HasPrefix(a, "--dis"), strings.HasPrefix(a, "--pat"),
				a == "--ours", a == "--theirs":
				forced = true
			case strings.HasPrefix(a, "--orp"):
				newBranch = true
			}
		case len(a) > 1 && a[0] == '-':
			flags := a[1:]
			staged = staged || strings.Contains(flags, "S")
			worktree = worktree || strings.Contains(flags, "W")
			newBranch = newBranch || strings.ContainsAny(flags, "bB")
			forced = forced || (sub != "restore" && strings.ContainsAny(flags, "fp"))
		case a != "":
			paths = append(paths, a)
		}
	}
	switch sub {
	case "restore":
		return !staged || worktree // --staged alone only unstages
	case "switch":
		return forced
	case "checkout":
		if forced || (!newBranch && len(paths) > 1) {
			return true
		}
		return !newBranch && len(paths) == 1 && looksLikePath(paths[0])
	}
	return false
}

// looksLikePath is true for a name more likely a file or folder than a branch: `.`, `src/`, `main.go`.
// A version such as release/1.2 is not.
func looksLikePath(s string) bool {
	if s == "." || s == ".." || strings.HasSuffix(s, "/") || strings.HasSuffix(s, `\`) || strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, ":") || strings.Contains(s, "*") {
		return true
	}
	return strings.IndexFunc(path.Ext(s), unicode.IsLetter) >= 0
}
