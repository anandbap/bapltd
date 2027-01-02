package identityd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAFileTheUserCanChangeIsNotProtected(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.py")
	if err := os.WriteFile(file, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, "", "a.py", filepath.Join(dir, "missing")} {
		if Protected(path) {
			t.Errorf("%q counted as protected", path)
		}
	}
	// The check must leave nothing behind and change nothing.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	if b, _ := os.ReadFile(file); string(b) != "one" {
		t.Fatalf("the file changed: %q", b)
	}
}
