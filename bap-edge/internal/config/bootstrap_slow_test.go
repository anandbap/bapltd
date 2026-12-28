package config

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
)

// A control plane that accepts the connection and never answers must not hold a command for long
// when there are rules on disk to run it with.
func TestBootstrap_HungControlPlaneGivesUpQuickly(t *testing.T) {
	state.ResetForTesting()
	defer state.ResetForTesting()
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", dir)

	const cedar = "permit(principal, action, resource);"
	polDir := filepath.Join(dir, "policy")
	if err := os.MkdirAll(polDir, 0700); err != nil {
		t.Fatal(err)
	}
	st, _ := json.Marshal(policystore.PolicyState{Version: 1, Digest: policystore.ComputeDigest(cedar, "")})
	_ = os.WriteFile(filepath.Join(polDir, "policy.cedar"), []byte(cedar), 0600)
	_ = os.WriteFile(filepath.Join(polDir, "policy-state.json"), st, 0600)

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release) // runs before Close, which waits for the handler

	start := time.Now()
	res, err := BootstrapControlPlane(srv.URL)
	if err != nil || !res.DegradedMode || res.PolicyPath == "" {
		t.Fatalf("expected the cached policy in degraded mode, got %+v, %v", res, err)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("waited %s on a hung control plane", took)
	}
}
