package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// An approval names a script's contents, so the identity service needs its full path, also after -I.
func TestFullPathsFindsScriptAfterInterpreterFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("probe.py", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := fullPaths([]string{"python3", "-I", "probe.py"}); !filepath.IsAbs(got[2]) {
		t.Fatalf("script not made absolute: %v", got)
	}
}
