//go:build windows

package identityd

import (
	"os"
	"testing"
)

func TestAYoungerProcessIsNotAParent(t *testing.T) {
	old := createdAt
	defer func() { createdAt = old }()
	self := os.Getpid()

	createdAt = func(int) (int64, error) { return 1, nil }
	parent, err := ParentOf(self)
	if err != nil {
		t.Fatal(err)
	}
	createdAt = func(pid int) (int64, error) {
		if pid == parent {
			return 2, nil // started after this process, so it cannot have started it
		}
		return 1, nil
	}
	if got, err := ParentOf(self); err == nil {
		t.Errorf("a reused number was taken for the parent: %d", got)
	}
}
