package authz

import (
	"os"

	"golang.org/x/sys/windows"
)

// tryLockFile takes an exclusive lock on the file, or fails at once.
func tryLockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped))
}
