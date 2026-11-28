//go:build !linux && !darwin && !windows

package sandbox

import (
	"os/exec"
)

// ConfigureSandbox fallback for other platforms.
func ConfigureSandbox(cmd *exec.Cmd) func() {
	return func() {}
}

// PostStartProcess fallback for other platforms, where nothing is applied.
func PostStartProcess(cmd *exec.Cmd) (func(), string) {
	return func() {}, ProfileNone
}
