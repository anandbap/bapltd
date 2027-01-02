package identityd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Protected reports whether this service's user can neither change the file at path nor add a file
// beside it. Only a plain refusal of permission counts: any other failure is "not protected".
func Protected(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	// Opening for writing changes nothing: there is no truncate and nothing is written.
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		f.Close()
		return false
	}
	if !errors.Is(err, fs.ErrPermission) {
		return false
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".bap-check-*")
	if err == nil {
		probe.Close()
		_ = os.Remove(probe.Name())
		return false
	}
	return errors.Is(err, fs.ErrPermission)
}
