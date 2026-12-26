package identityd

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// Found is a file that starts, or could be, an agent. Only its path and hash are reported.
type Found struct {
	Program     string `json:"program"`
	Kind        string `json:"kind"` // script | program | launcher
	Fingerprint string `json:"fingerprint,omitempty"`
}

// KindLauncher is a batch or shell file: it can never be an agent, and is listed to be rewritten.
const KindLauncher = "launcher"

const maxFound, maxWalked = 500, 20000

// Scan lists what is under the folders an operator names, to add in bulk on /agents. It approves
// nothing. truncated says that a limit was reached.
func Scan(dirs []string) (found []Found, truncated bool, err error) {
	found = []Found{} // an empty scan is still a list
	walked := 0
	for _, dir := range dirs {
		if dir, err = filepath.Abs(dir); err != nil {
			return nil, false, err
		}
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil && path == dir:
				return err
			case err != nil:
				return nil
			case d.IsDir():
				if name := d.Name(); path != dir && (strings.HasPrefix(name, ".") || slices.Contains([]string{"node_modules", "venv", "__pycache__"}, name)) {
					return fs.SkipDir
				}
				return nil
			case !d.Type().IsRegular():
				return nil
			}
			if walked++; walked > maxWalked || len(found) >= maxFound {
				truncated = true
				return fs.SkipAll
			}
			switch ext := strings.ToLower(filepath.Ext(path)); ext {
			case ".ps1", ".py", ".js", ".mjs", ".cjs":
				if hash, err := hashBinaryFile(path); err == nil {
					found = append(found, Found{path, KindScript, hash})
				}
			case ".bat", ".cmd", ".sh":
				found = append(found, Found{path, KindLauncher, ""})
			default:
				if info, err := d.Info(); err != nil || ext != ".exe" && info.Mode()&0o111 == 0 {
					return nil
				}
				if hash, err := ProgramFingerprint(path); err == nil {
					found = append(found, Found{path, KindProgram, hash})
				}
			}
			return nil
		})
		if err != nil {
			return nil, false, err
		}
	}
	return found, truncated, nil
}
