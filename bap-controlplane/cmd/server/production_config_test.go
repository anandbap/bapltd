package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestProductionRequiresAllStableSigningIdentities(t *testing.T) {
	secret, policy, workload := strings.Repeat("s", 32), strings.Repeat("ab", 32), base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name, secret, policy, workload string
		valid                          bool
	}{
		{"configured", secret, policy, workload, true},
		{"missing managed key", secret, policy, "", false},
		{"bad managed encoding", secret, policy, "not-base64", false},
		{"short managed seed", secret, policy, base64.StdEncoding.EncodeToString(make([]byte, 16)), false},
		{"bad policy hex", secret, strings.Repeat("zz", 32), workload, false},
		{"short signing secret", "short", policy, workload, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateProductionSigning(tc.secret, tc.policy, tc.workload); (err == nil) != tc.valid {
				t.Fatalf("valid=%t error=%v", tc.valid, err)
			}
		})
	}
}
