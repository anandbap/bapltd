package capability

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"bap-edge/internal/state"
)

// CheckMount rejects a mount that would hand a sandbox something it must never see: a path that is, or
// contains, the home folder or a credential location, or that overlaps BAP's own state folder.
func CheckMount(path string) error {
	p := resolvePath(expandHome(path))
	var guarded []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		guarded = append(guarded, home)
		for _, m := range MaskedPaths {
			guarded = append(guarded, filepath.Join(home, strings.TrimPrefix(m, "~/")))
		}
	}
	stateDir := resolvePath(state.Dir())
	for _, g := range append(guarded, stateDir) {
		if within(p, resolvePath(g)) {
			return fmt.Errorf("%q contains %q: %w", path, g, ErrImmutable)
		}
	}
	if within(stateDir, p) {
		return fmt.Errorf("%q is inside BAP's state folder: %w", path, ErrImmutable)
	}
	return nil
}

// resolvePath follows links as far as the path exists.
func resolvePath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	rest := ""
	for cur := p; ; cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		if filepath.Dir(cur) == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

// within reports whether inner is dir or lies below it.
func within(dir, inner string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		dir, inner = strings.ToLower(dir), strings.ToLower(inner)
	}
	rel, err := filepath.Rel(dir, inner)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Things in a workspace that the developer's own tools later run or trust.
var (
	protectedDirs  = []string{".git/hooks", ".claude", ".codex", ".bap"}
	protectedFiles = []string{".git/config", "CLAUDE.md", "AGENTS.md", "GEMINI.md", "CODEX.md", ".cursorrules", ".github/copilot-instructions.md", "policy.cedar"}
)

// Protection is what a sandbox must hold back inside an otherwise writable workspace.
type Protection struct {
	Pins     []string // directories that must not be renamed or replaced, but stay writable inside
	ReadOnly []string
	Secrets  []string // hidden from the agent altogether
}

// Protect lists what exists in the workspace now. A protected path that links out of the workspace is
// refused: the agent could replace the link.
func Protect(workspace string) (Protection, error) {
	var out Protection
	root := resolvePath(workspace)
	add := func(list *[]string, rel string) error {
		path := filepath.Join(workspace, filepath.FromSlash(rel))
		if _, err := os.Lstat(path); err != nil {
			return nil // absent, or below a .git that is a file
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("cannot protect %s: %w", path, err)
		}
		if !within(root, real) {
			return fmt.Errorf("cannot protect %s: it links outside the workspace", path)
		}
		// shortcut: a link that stays inside the workspace protects its target, not the link itself.
		inside, err := filepath.Rel(root, real)
		if err != nil {
			return err
		}
		*list = append(*list, filepath.Join(workspace, inside))
		return nil
	}
	if info, err := os.Lstat(filepath.Join(workspace, ".git")); err == nil {
		if info.IsDir() {
			out.Pins = append(out.Pins, filepath.Join(workspace, ".git"))
		} else if err := add(&out.ReadOnly, ".git"); err != nil { // a worktree's pointer to its data
			return Protection{}, err
		}
	}
	for _, rel := range append(append([]string(nil), protectedDirs...), protectedFiles...) {
		if err := add(&out.ReadOnly, rel); err != nil {
			return Protection{}, err
		}
	}
	// A folder holding a protected file must not be renamed, or a new file could take the old name.
	for _, dir := range protectedParents() {
		if err := add(&out.Pins, dir); err != nil {
			return Protection{}, err
		}
	}
	// shortcut: walks the whole workspace at launch and skips dependency folders; a .env created during
	// the run, or a private key named *.pem, is not hidden.
	_ = filepath.WalkDir(workspace, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && isSecretName(d.Name()) {
			out.Secrets = append(out.Secrets, path)
		}
		return nil
	})
	return out, nil
}

func isSecretName(name string) bool {
	n := strings.ToLower(name)
	if n == ".env.example" || n == ".env.sample" || n == ".env.template" {
		return false // templates with no secrets in them, which agents need
	}
	return n == ".env" || strings.HasPrefix(n, ".env.") || n == "id_rsa" || n == "id_ed25519"
}

// protectedParents are the folders, other than .git, that directly hold a protected file.
func protectedParents() []string {
	var out []string
	for _, f := range protectedFiles {
		if i := strings.LastIndex(f, "/"); i > 0 && f[:i] != ".git" {
			out = append(out, f[:i])
		}
	}
	return out
}

// PrepareProtection creates the protected folders that are missing, because a mount or an ACL cannot
// protect a path that does not exist. They are never removed: another run may be relying on them.
// The returned function warns about protected files that appeared during the run.
func PrepareProtection(workspace string) (func(), error) {
	var absent []string
	for _, rel := range append([]string{".git"}, protectedFiles...) {
		path := filepath.Join(workspace, filepath.FromSlash(rel))
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			absent = append(absent, path)
		}
	}
	report := func() {
		for _, path := range absent {
			if _, err := os.Lstat(path); err == nil {
				fmt.Fprintf(os.Stderr, "bap: %s appeared during this run. Your tools may obey it: check it before using them.\n", path)
			}
		}
	}
	for _, rel := range protectedDirs {
		if strings.HasPrefix(rel, ".git/") {
			if info, err := os.Lstat(filepath.Join(workspace, ".git")); err != nil || !info.IsDir() {
				continue
			}
		}
		dir := filepath.Join(workspace, filepath.FromSlash(rel))
		if _, err := os.Lstat(dir); err == nil {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("protect %s: %w", dir, err)
		}
	}
	return report, nil
}

// protectMounts is the bubblewrap form of Protect. It must follow the workspace mount.
func protectMounts(workspace string) ([]string, error) {
	p, err := Protect(workspace)
	if err != nil {
		return nil, err
	}
	var args []string
	for _, d := range p.Pins {
		args = append(args, "--bind", filepath.ToSlash(d), filepath.ToSlash(d))
	}
	for _, r := range p.ReadOnly {
		args = append(args, "--ro-bind", filepath.ToSlash(r), filepath.ToSlash(r))
	}
	for _, s := range p.Secrets {
		args = append(args, "--ro-bind", "/dev/null", filepath.ToSlash(s))
	}
	return args, nil
}
