//go:build darwin

package sandbox

import (
	"os/exec"
	"syscall"
)

// ConfigureSandbox configures sandbox attributes for Darwin (macOS).
func ConfigureSandbox(cmd *exec.Cmd) func() {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return func() {}
}

// PostStartProcess has nothing to add on Darwin: the process only has its own process group.
func PostStartProcess(cmd *exec.Cmd) (func(), string) {
	return func() {}, "darwin-posix"
}
