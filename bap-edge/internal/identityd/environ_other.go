//go:build !windows && !linux && !darwin

package identityd

import "errors"

// Not implemented: what cannot be checked is refused.
func environment(int) ([]string, error) { return nil, errors.New("environment not available") }
