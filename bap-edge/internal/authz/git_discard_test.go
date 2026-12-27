package authz

import "testing"

func TestGitCommandsThatDiscardChanges(t *testing.T) {
	for command, discards := range map[string]bool{
		"git restore main.go": true, "git restore .": true, "git restore --staged --worktree a.go": true,
		"git restore -SW a.go": true, "git restore --staged --work a.go": true, "git restore --source=HEAD~1 a": true,
		"git restore --staged a.go": false, "git restore -S .": false,

		"git checkout .": true, "git checkout -- main": true, "git checkout main.go": true, "git checkout src/": true,
		"git checkout HEAD src": true, "git checkout -f main": true, "git checkout --forc main": true,
		"git checkout -p": true, "git checkout --theirs a": true,
		"git checkout main": false, "git checkout -b feature origin/main": false, "git checkout release/1.2": false,
		"git checkout main 2>&1": false, "git checkout main > out.log": false, "git checkout --track origin/x": false,

		"git switch -f main": true, "git switch --discard-changes main": true,
		"git switch dev": false, "git switch -c topic": false,
	} {
		got := Decompose("git", command, command).CanonicalAction == gitDiscardAction
		if got != discards {
			t.Errorf("%-45s discards=%v, want %v", command, got, discards)
		}
	}
}
