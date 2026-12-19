//go:build !linux && !windows && !darwin

package cmd

import (
	"errors"
	"runtime"
)

func runBoxedAgent(agentOptions) error {
	return errors.New("`bapedge agent` is implemented on Linux only for now (this is " + runtime.GOOS + "). Nothing was run")
}
