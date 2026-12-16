//go:build !linux

package cmd

import (
	"context"
	"errors"
	"io"
)

// The helper is part of `bapedge agent --confine`, which is Linux only.

func IsBoxProgramName(string) bool { return false }

func RunBoxProgram([]string) int { return 126 }

func RunHelper() error { return errors.New("--confine is available on Linux") }

func confinedShellExec(context.Context, []string, string, io.Reader, io.Writer, io.Writer) (bool, int, error) {
	return false, 0, nil
}
