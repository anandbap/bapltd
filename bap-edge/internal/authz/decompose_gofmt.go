package authz

import (
	"path/filepath"
	"strings"
)

// decomposeGofmt maps `gofmt` to the file actions it really performs, so formatting is not treated as
// an unknown binary. It is deliberately narrow; it returns ok=false (and so a human decides) for
// anything it cannot prove is a plain check or an in-place format of workspace files:
//
//   - only the flags -l -d -s -e -r <rule> -w are understood; anything else (for example -cpuprofile,
//     which writes a file of its own choosing) is not
//   - every path must be relative and stay inside the workspace (no absolute path, "..", "~", or
//     variable expansion)
//   - -w with no path is refused rather than guessed
//
// Without -w gofmt only reads and prints; with -w it rewrites the named files in place.
func decomposeGofmt(tokens []string) (DecomposedAction, bool) {
	write := false
	var paths []string
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if t == "--" {
			paths = append(paths, tokens[i+1:]...)
			break
		}
		if !strings.HasPrefix(t, "-") {
			paths = append(paths, t)
			continue
		}
		name := strings.TrimLeft(t, "-")
		value := ""
		if eq := strings.Index(name, "="); eq >= 0 {
			name, value = name[:eq], name[eq+1:]
		}
		switch name {
		case "l", "d", "s", "e":
		case "w":
			write = value == "" || strings.EqualFold(value, "true")
		case "r":
			if value == "" {
				i++ // the rewrite rule is the next word, not a path
			}
		default:
			return DecomposedAction{}, false
		}
	}
	if write && len(paths) == 0 {
		return DecomposedAction{}, false
	}
	for _, p := range paths {
		if !gofmtLocalPath(p) {
			return DecomposedAction{}, false
		}
	}
	target := "stdin"
	if len(paths) > 0 {
		target = filepath.ToSlash(filepath.Clean(paths[0]))
	}
	if write {
		return DecomposedAction{CanonicalAction: "fs:file:write", CanonicalResource: "file://" + target, ActionType: "write", TargetEntity: target}, true
	}
	return DecomposedAction{CanonicalAction: "fs:file:read", CanonicalResource: "file://" + target, ActionType: "read", TargetEntity: target}, true
}

// gofmtLocalPath reports a path that is relative and cannot leave the workspace.
func gofmtLocalPath(p string) bool {
	// ":" rules out drive letters and NTFS alternate data streams on every OS the broker runs on.
	if p == "" || strings.HasPrefix(p, "~") || strings.ContainsAny(p, "$%`:") {
		return false
	}
	return filepath.IsLocal(filepath.FromSlash(p))
}
