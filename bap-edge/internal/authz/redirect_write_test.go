package authz

import (
	"strings"
	"testing"
)

// A redirect writes a file, so it needs a write permit whatever program it is attached to.
func TestRedirectsNeedAWritePermit(t *testing.T) {
	ws := t.TempDir()
	writes := func(cmd string) (targets []string, escapes bool) {
		name, rest, _ := strings.Cut(cmd, " ")
		for _, c := range ResolveZSPCommandChecks(cmd, name, rest, "", "", ws, "bash") {
			if c.Action == "fs:file:write" {
				targets = append(targets, c.CanonicalResource)
				escapes = escapes || c.EscapesWorkspace
			}
		}
		return targets, escapes
	}
	for _, cmd := range []string{
		"cat a.go > b.go",
		"echo x >> b.go",
		"cat > b.go <<'EOF'\nx\nEOF",
		"cat a.go 2> b.go",
		"cat a.go &> b.go",
		"ls && cat a.go > b.go",
		"echo $(cat a.go > b.go)",
	} {
		if got, escapes := writes(cmd); len(got) != 1 || !strings.HasSuffix(got[0], "/b.go") || escapes {
			t.Errorf("%q: writes %v escapes %v, want one write of b.go", cmd, got, escapes)
		}
	}
	if _, escapes := writes("cat a.go > ../outside.go"); !escapes {
		t.Error("a redirect out of the workspace was not flagged")
	}
	for _, cmd := range []string{"cat a.go 2>&1", "cat a.go 2>/dev/null", "cat a.go >&2", "echo x > /dev/stderr", `grep ">" a.go`, "cat < a.go"} {
		if got, _ := writes(cmd); len(got) != 0 {
			t.Errorf("%q writes no file, got %v", cmd, got)
		}
	}
}
