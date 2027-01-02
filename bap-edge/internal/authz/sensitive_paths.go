package authz

import (
	"path"
	"path/filepath"
	"strings"
)

// Sensitive paths: files a person approves before an agent changes them, because changing them runs
// code with more authority than the agent has. See
// docs/superpowers/specs/2026-12-28-sensitive-paths-design.md.

const (
	SensitiveWriteAction = "fs:sensitive:write"
	// SensitiveUnknownAction is what a write becomes when the company list cannot be read. Denied.
	SensitiveUnknownAction = "fs:sensitive:unknown"
	repoFileScheme         = "repofile://"
)

// CompanySensitivePaths returns the administrator's extra entries: a workspace-relative file, or a
// folder ending in "/". An error means the list cannot be trusted and writes are refused.
var CompanySensitivePaths = func() ([]string, error) { return nil, nil }

// SensitiveFile reports whether p, resolved from dir, is a sensitive file or a folder holding one, and
// the resource that names it. The path is judged the way IsProtectedTarget judges it.
func SensitiveFile(p, dir, workspaceRoot string) (string, bool, error) {
	p = strings.TrimSpace(p)
	if p == "" || IsStandardDevicePath(p) {
		return "", false, nil
	}
	lexical := filepath.FromSlash(p)
	if !filepath.IsAbs(lexical) {
		lexical = filepath.Join(dir, lexical)
	}
	canonical := ResolveCanonicalPath(p, dir)
	candidates := []string{lexical, canonical}
	if strings.ContainsAny(p, "*?[") {
		candidates = append(candidates, expandWildcards(lexical)...)
	}
	roots := []string{filepath.Clean(workspaceRoot), ResolveCanonicalPath(workspaceRoot, workspaceRoot)}
	relative := func(c string) string { return strings.ToLower(sameFileName(relativeToAny(c, roots))) }
	company, err := CompanySensitivePaths()
	if err != nil {
		return repoFileScheme + relative(canonical), false, err
	}
	for _, c := range candidates {
		if builtInSensitive(c) || listedSensitive(relative(c), company) {
			return repoFileScheme + relative(canonical), true, nil
		}
	}
	return "", false, nil
}

// builtInSensitive matches at any depth: CI workflows and actions, CODEOWNERS, .github itself, and
// the git hooks and config, which git runs code from.
func builtInSensitive(p string) bool {
	norm := "/" + strings.ToLower(strings.Trim(sameFileName(p), "/")) + "/"
	return strings.Contains(norm, "/.github/workflows/") || strings.Contains(norm, "/.github/actions/") ||
		strings.HasSuffix(norm, "/.github/") || strings.HasSuffix(norm, "/codeowners/") ||
		strings.Contains(norm, "/.git/hooks/") || strings.HasSuffix(norm, "/.git/config/") ||
		strings.HasSuffix(norm, "/.git/config.worktree/")
}

func listedSensitive(relative string, entries []string) bool {
	for _, entry := range entries {
		entry = strings.ToLower(entry)
		name := strings.TrimSuffix(entry, "/")
		// The entry itself, anything inside a listed folder, or a folder that holds the entry.
		if relative == name || (strings.HasSuffix(entry, "/") && strings.HasPrefix(relative, entry)) ||
			strings.HasPrefix(name, relative+"/") {
			return true
		}
	}
	return false
}

// isReadTool reports a file tool that changes nothing.
func isReadTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "read", "view", "view_file", "read_file", "show_file", "get_file", "notebookread",
		"grep", "grep_search", "glob", "find_by_name", "ls", "list_dir", "listdirectory":
		return true
	}
	return false
}

// SensitiveChecks returns a check for every sensitive file a command with these arguments, run in
// dir, would change.
func SensitiveChecks(args []string, dir, workspaceRoot string) []ZSPActionCheck {
	var checks []ZSPActionCheck
	seen := map[string]bool{}
	for _, target := range append(ModifiedTargets(args, dir), gitMovedPaths(args)...) {
		resource, sensitive, err := SensitiveFile(strings.Trim(target, "\"'"), dir, workspaceRoot)
		action := SensitiveWriteAction
		if err != nil {
			action = SensitiveUnknownAction
		} else if !sensitive {
			continue
		}
		if !seen[resource] {
			seen[resource] = true
			checks = append(checks, ZSPActionCheck{Action: action, CanonicalResource: resource})
		}
	}
	return checks
}

// HiddenSensitive returns the sensitive files seen only from the folder a command really runs in:
// those the command's own checks, resolved from the workspace root, did not name.
func HiddenSensitive(args []string, dir, workspaceRoot string) []ZSPActionCheck {
	if len(args) == 0 {
		return nil
	}
	found := SensitiveChecks(args, dir, workspaceRoot)
	if len(found) == 0 {
		return nil
	}
	named := map[string]bool{}
	for _, c := range ResolveZSPCommandChecks(joinArgsQuoted(args), args[0], strings.Join(args[1:], " "), "", "", workspaceRoot) {
		named[c.CanonicalResource] = true
	}
	var hidden []ZSPActionCheck
	for _, c := range found {
		if !named[c.CanonicalResource] {
			hidden = append(hidden, c)
		}
	}
	return hidden
}

// SensitiveRedirect returns the check for a redirect, opened from dir, that writes a sensitive file.
func SensitiveRedirect(target, dir, workspaceRoot string) (ZSPActionCheck, bool) {
	resource, sensitive, err := SensitiveFile(target, dir, workspaceRoot)
	if err != nil {
		return ZSPActionCheck{Action: SensitiveUnknownAction, CanonicalResource: resource}, true
	}
	return ZSPActionCheck{Action: SensitiveWriteAction, CanonicalResource: resource}, sensitive
}

// gitMovedPaths lists what `git mv` and `git rm` change. Git does these without asking.
func gitMovedPaths(args []string) []string {
	if len(args) == 0 || strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(args[0], `\`, "/"))), ".exe") != "git" {
		return nil
	}
	folder, i := "", 1
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if (args[i] == "-C" || args[i] == "-c") && i+1 < len(args) {
			if args[i] == "-C" {
				folder = args[i+1]
			}
			i++
		}
		i++
	}
	if i >= len(args) || (args[i] != "mv" && args[i] != "rm") {
		return nil
	}
	var paths []string
	for _, a := range args[i+1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if folder != "" && !filepath.IsAbs(a) {
			a = filepath.Join(folder, a)
		}
		paths = append(paths, a)
	}
	return paths
}
