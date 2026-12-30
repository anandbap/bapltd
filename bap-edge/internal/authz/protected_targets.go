package authz

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Protected targets, judged on the arguments a command actually receives. The broker screens the
// script text, where a path held in a shell variable is invisible; bapsh calls these after
// expansion. Approval never covers a protected target.

// brokerProtectedNames adds the broker's anti-tampering assets to those nativeProtectedTarget knows.
var brokerProtectedNames = map[string]bool{
	".bap-session.json": true, ".bap-revoked": true, "bap-config.json": true,
	"bapedge": true, "cchook-interceptor.exe": true,
	"bapcontrolplane": true, "bapcontrolplane.exe": true,
	"bapgateway": true, "bapgateway.exe": true,
}

// IsProtectedTarget reports whether p, resolved from dir, is a policy or instruction file, BAP
// state, hook settings or a BAP binary. Wildcards are expanded, because cmd.exe and PowerShell
// expand them after this check.
func IsProtectedTarget(p, dir, workspaceRoot string) bool {
	p = strings.TrimSpace(p)
	if p == "" || IsStandardDevicePath(p) {
		return false
	}
	lexical := filepath.FromSlash(p)
	if !filepath.IsAbs(lexical) {
		lexical = filepath.Join(dir, lexical)
	}
	candidates := []string{lexical, ResolveCanonicalPath(p, dir)}
	if strings.ContainsAny(p, "*?[") {
		candidates = append(candidates, expandWildcards(lexical)...)
	}
	roots := []string{filepath.Clean(workspaceRoot), ResolveCanonicalPath(workspaceRoot, workspaceRoot)}
	for _, candidate := range candidates {
		if IsBAPAuthorityPath(candidate) {
			return true
		}
		// Judge folder markers inside the workspace only: a worktree may itself sit under .claude.
		name := sameFileName(relativeToAny(candidate, roots))
		if nativeProtectedTarget(name) || brokerProtectedNames[strings.ToLower(path.Base(name))] {
			return true
		}
	}
	return false
}

func relativeToAny(target string, roots []string) string {
	for _, root := range roots {
		if root == "" || root == "." {
			continue
		}
		rel, err := filepath.Rel(root, filepath.FromSlash(target))
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return rel
		}
	}
	return target
}

// sameFileName drops the spellings NTFS treats as the same file: stream suffixes and trailing
// dots or spaces.
func sameFileName(p string) string {
	segments := strings.Split(filepath.ToSlash(p), "/")
	for i, segment := range segments {
		if i == 0 && len(segment) == 2 && segment[1] == ':' {
			continue
		}
		if colon := strings.Index(segment, ":"); colon > 0 {
			segment = segment[:colon]
		}
		if trimmed := strings.TrimRight(segment, ". "); trimmed != "" {
			segment = trimmed
		}
		segments[i] = segment
	}
	return strings.Join(segments, "/")
}

// expandWildcards returns the existing paths an absolute wildcard pattern names, ignoring case.
func expandWildcards(pattern string) []string {
	volume := filepath.VolumeName(pattern)
	segments := strings.Split(strings.TrimPrefix(filepath.ToSlash(pattern[len(volume):]), "/"), "/")
	matches := []string{volume + string(filepath.Separator)}
	for _, segment := range segments {
		var next []string
		for _, parent := range matches {
			if !strings.ContainsAny(segment, "*?[") {
				next = append(next, filepath.Join(parent, segment))
				continue
			}
			entries, err := os.ReadDir(parent)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if wildcardMatches(strings.ToLower(segment), strings.ToLower(entry.Name())) {
					next = append(next, filepath.Join(parent, entry.Name()))
				}
			}
		}
		matches = next
	}
	return matches
}

func wildcardMatches(pattern, name string) bool {
	if ok, err := path.Match(pattern, name); err == nil && ok {
		return true
	}
	// cmd.exe also lets '?' match nothing: "policy.cedar?" names policy.cedar.
	loose := strings.NewReplacer(`\*`, ".*", `\?`, ".?").Replace(regexp.QuoteMeta(pattern))
	ok, err := regexp.MatchString("^"+loose+"$", name)
	return err == nil && ok
}

// Commands that change every file they name.
var modifiesEveryOperand = map[string]bool{
	"rm": true, "del": true, "erase": true, "unlink": true, "rmdir": true, "rd": true, "shred": true,
	"truncate": true, "chmod": true, "chown": true, "attrib": true, "icacls": true, "touch": true,
	"tee": true, "tee-object": true, "mv": true, "move": true, "ren": true, "rename": true,
	"remove-item": true, "ri": true, "move-item": true, "mi": true, "rename-item": true, "rni": true,
	"new-item": true, "ni": true, "set-content": true, "sc": true, "add-content": true, "ac": true,
	"clear-content": true, "clc": true, "out-file": true,
}

// Commands that change only their destination.
var modifiesDestination = map[string]bool{
	"cp": true, "copy": true, "copy-item": true, "cpi": true, "ln": true,
}

// CommandModifiesFiles reports whether the lower-case command name changes files it is given.
func CommandModifiesFiles(name string) bool {
	return modifiesEveryOperand[name] || modifiesDestination[name] || name == "dd"
}

var cmdSwitchRe = regexp.MustCompile(`^/[A-Za-z?](:[\w-]*)?$`)

// writtenByCopy lists what copying sources to destination writes: the destination itself and,
// when it is a folder, each source name inside it.
func writtenByCopy(destination string, sources []string, dir string) []string {
	written := []string{destination}
	resolved := ResolveCanonicalPath(destination, dir)
	if info, err := os.Stat(resolved); err == nil && info.IsDir() {
		for _, source := range sources {
			written = append(written, filepath.Join(resolved, path.Base(strings.ReplaceAll(source, `\`, "/"))))
		}
	}
	return written
}

// ProtectedCommandTarget returns the protected asset that a command, run in dir with these
// arguments, would modify.
func ProtectedCommandTarget(args []string, dir, workspaceRoot string) (string, bool) {
	for _, target := range ModifiedTargets(args, dir) {
		if IsProtectedTarget(target, dir, workspaceRoot) {
			return target, true
		}
	}
	return "", false
}

// ModifiedTargets lists the paths a command with these arguments, run in dir, would modify.
func ModifiedTargets(args []string, dir string) []string {
	if len(args) < 2 {
		return nil
	}
	name := strings.ToLower(path.Base(strings.ReplaceAll(args[0], `\`, "/")))
	name = strings.TrimSuffix(name, ".exe")

	var operands []string
	destination, expectDestination, inPlace := "", false, false
	for _, arg := range args[1:] {
		lower := strings.ToLower(arg)
		switch {
		case expectDestination:
			destination, expectDestination = arg, false
		case modifiesDestination[name] && (lower == "-t" || strings.HasPrefix(lower, "-dest")) && !strings.ContainsAny(arg, "=:"):
			expectDestination = true
		case strings.HasPrefix(arg, "-"):
			if isSedInPlaceFlag(arg) { // only read for sed, below
				inPlace = true
			}
			// -Path:file and --target-directory=dir carry a path in the flag itself.
			if i := strings.IndexAny(arg, "=:"); i >= 0 {
				switch flag := lower[:i]; {
				case strings.HasPrefix(flag, "-dest"), flag == "--target-directory":
					destination = arg[i+1:]
				case !modifiesDestination[name] || flag == "-path" || flag == "-literalpath":
					operands = append(operands, arg[i+1:])
				}
			}
		case cmdSwitchRe.MatchString(arg):
		case name == "dd":
			if value, ok := strings.CutPrefix(arg, "of="); ok {
				operands = append(operands, value)
			}
		default:
			operands = append(operands, arg)
		}
	}

	var targets []string
	switch {
	case modifiesEveryOperand[name], name == "dd", name == "sed" && inPlace:
		targets = operands
		if destination != "" {
			targets = append(targets, destination)
		}
	case modifiesDestination[name]:
		switch {
		case destination != "":
			targets = writtenByCopy(destination, operands, dir)
		case len(operands) == 1:
			targets = writtenByCopy(".", operands, dir) // cmd.exe copies a single operand into the current folder
		default:
			// Any later operand may be the destination: a flag value can follow the real one.
			for i := 1; i < len(operands); i++ {
				targets = append(targets, writtenByCopy(operands[i], operands[:i], dir)...)
			}
		}
	}

	var all []string
	for _, target := range targets {
		// PowerShell accepts a comma-separated list, and cmd.exe also splits on ';' and '='.
		parts := strings.FieldsFunc(target, func(r rune) bool { return r == ',' || r == ';' || r == '=' })
		all = append(append(all, target), parts...)
	}
	return all
}
