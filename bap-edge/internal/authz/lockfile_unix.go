//go:build !windows

package authz

import (
	"os"
	"syscall"
)

// tryLockFile takes an exclusive lock on the file, or fails at once.
func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
