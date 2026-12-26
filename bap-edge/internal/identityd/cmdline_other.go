//go:build !windows && !linux && !darwin

package identityd

import "errors"

// Not implemented: an interpreter cannot be fingerprinted here, so it cannot be approved.
func commandLine(int) ([]string, error) { return nil, errors.New("command line not available") }
