//go:build !windows

package egress

import "errors"

func runWithoutChildren(_, _ []string) (int, error) {
	return 2, errors.New("shim: --no-children is only implemented on Windows")
}
