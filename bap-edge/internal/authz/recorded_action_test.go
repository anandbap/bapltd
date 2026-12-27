package authz

import (
	"strings"
	"testing"
)

func TestACompoundCommandIsRecordedByItsRealAction(t *testing.T) {
	ws := t.TempDir()
	for _, c := range [][2]string{
		{"cd x; go vet ./...", "dev:go:vet"},
		{"git status && git push", "git:push:write"},
		{"git log && git commit -m m", "git:commit:write"},
		{"git status", "git:inspect:read"},
		{"cd x && git status", "git:inspect:read"},
		{"cd x && go test ./... 2>&1 | tail -5", "dev:go:test"},
		{"go test ./... 2>$null; git status", "dev:go:test"},
		{"go test ./... > out.txt", "dev:go:test"},
	} {
		command, want := c[0], c[1]
		words := strings.Fields(command)
		if got := RecordedAction(words[0], command, strings.Join(words[1:], " "), ws).CanonicalAction; got != want {
			t.Errorf("%q -> %s; want %s", command, got, want)
		}
	}
}
