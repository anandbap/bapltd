//go:build !windows && !linux && !darwin

package identityd

import "errors"

func attestProcessOS(int) (string, string, error) {
	return "", "", errors.New("workload attestation is not supported on this platform")
}
