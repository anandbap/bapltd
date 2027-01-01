package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func TestSignedRulesExceptionIsAccepted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	t.Setenv("BAP_RULES_ADMIN_PUBLIC_KEY", base64.StdEncoding.EncodeToString(pub))
	t.Setenv("BAP_RULES_EXCEPTION", SignRulesException(priv, now.Add(time.Hour)))
	if !rulesExceptionValid(now) {
		t.Fatal("the exception this server signs is not one it accepts")
	}
}

func TestProductionCanTurnRulesOnAtStart(t *testing.T) {
	s := setupTestServer()
	s.SetEnvironmentMode("prod")
	t.Setenv("BAP_RULES_EXCEPTION", "")
	t.Setenv("BAP_ENFORCE_GRANT_RULES", "true")
	if err := s.prepareGrantRules(false, time.Now()); err != nil {
		t.Fatalf("an existing installation could not turn its rules on: %v", err)
	}
	if !s.policyStore.GrantRules().Enforce {
		t.Fatal("rules are still off")
	}
}
