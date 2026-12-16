//go:build !linux

package cmd

import "errors"

// RunConfine is part of `bapedge agent`, which runs agents in a sandbox on Linux only.
func RunConfine([]string) error { return errors.New("--confine is available on Linux") }
