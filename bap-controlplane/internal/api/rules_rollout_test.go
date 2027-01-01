package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func TestProductionNeedsEnforcedGrantRules(t *testing.T) {
	s := setupTestServer()
	s.SetEnvironmentMode("prod")
	t.Setenv("BAP_RULES_EXCEPTION", "")
	if err := s.prepareGrantRules(false, time.Now()); err == nil {
		t.Fatal("production accepted an existing installation with rules off")
	}
}

func TestRulesOffExceptionExpires(t *testing.T) {
	s := setupTestServer()
	s.SetEnvironmentMode("prod")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	payload := "bap:rules-off:v1:" + until.Format(time.RFC3339)
	sig := ed25519.Sign(priv, []byte(payload))
	t.Setenv("BAP_RULES_ADMIN_PUBLIC_KEY", base64.StdEncoding.EncodeToString(pub))
	t.Setenv("BAP_RULES_EXCEPTION", payload+"."+base64.RawURLEncoding.EncodeToString(sig))
	if err := s.prepareGrantRules(false, until.Add(-time.Second)); err != nil {
		t.Fatalf("valid signed exception rejected: %v", err)
	}
	if err := s.prepareGrantRules(false, until); err == nil {
		t.Fatal("production accepted an expired rules exception")
	}
}
