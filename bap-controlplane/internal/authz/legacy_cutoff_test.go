package authz

import (
	"testing"
	"time"
)

func TestLegacyCredentialRefusedAfterCutoff(t *testing.T) {
	cutoff := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
	c := &GrantClaims{Iat: cutoff.Add(-time.Hour).Unix(), Exp: cutoff.Add(364 * 24 * time.Hour).Unix()}
	if !isWorkstationCredentialAt(c, cutoff.Add(-time.Second)) {
		t.Fatal("legacy rollout window closed early")
	}
	if isWorkstationCredentialAt(c, cutoff) || isWorkstationCredentialAt(c, cutoff.Add(time.Second)) {
		t.Fatal("untyped credential accepted after cutoff")
	}
}
