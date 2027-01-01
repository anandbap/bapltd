//go:build !windows

package main

import "os"

// ownerOnly leaves path open to the current account only.
func ownerOnly(path string) error { return os.Chmod(path, 0o700) }
