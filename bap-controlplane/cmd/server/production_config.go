package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Every active authority path needs stable signing identity across restart.
// Validate supplied configuration only; never generate replacement production keys.
func validateProductionSigning(secret, policySeed, workloadSeed string) error {
	policy, policyErr := hex.DecodeString(policySeed)
	if len(secret) < 32 || policyErr != nil || len(policy) != ed25519.SeedSize {
		return fmt.Errorf("production requires stable BAP_SECRET_KEY (at least 32 characters) and BAP_POLICY_SIGNING_SEED (64 hex characters)")
	}
	workload, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(workloadSeed))
	if err != nil || len(workload) != ed25519.SeedSize {
		return fmt.Errorf("production requires stable BAP_WORKLOAD_ISSUER_KEY (base64 Ed25519 seed of 32 bytes); refusing ephemeral managed authority")
	}
	return nil
}
