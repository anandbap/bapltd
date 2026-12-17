package authz

import "testing"

// `go -C <dir> test` is `go test` in <dir>. It used to classify as the unknown action dev:go:-C, which
// always needed a human and could never match a rule for dev:go:test.
func TestDecomposeGoDashCInsideTheWorkspace(t *testing.T) {
	for cmd, want := range map[string]string{
		"go -C bap-edge test ./cmd":                  "dev:go:test",
		"go -C bap-edge vet ./...":                   "dev:go:vet",
		"go -C bap-edge build -o dist/x.exe .":       "dev:go:build",
		`go -C bap-controlplane\internal test ./...`: "dev:go:test",
		"go test ./cmd":                              "dev:go:test",
	} {
		if got := Decompose("go", cmd, "").CanonicalAction; got != want {
			t.Errorf("%q -> %s; want %s", cmd, got, want)
		}
	}
}

// A folder outside the workspace must not be read through: the command keeps the unknown action.
func TestDecomposeGoDashCOutsideTheWorkspaceStaysUnknown(t *testing.T) {
	for _, cmd := range []string{
		"go -C ../other test ./...",
		"go -C /etc test ./...",
		`go -C C:\Windows test ./...`,
		"go -C ~/x test ./...",
		"go -C $HOME test ./...",
		"go -C",
		"go -C bap-edge",
	} {
		if got := Decompose("go", cmd, "").CanonicalAction; got != "dev:go:-C" {
			t.Errorf("%q -> %s; want dev:go:-C so a human decides", cmd, got)
		}
	}
}
