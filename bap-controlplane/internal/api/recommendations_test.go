package api

import (
	"net/http"
	"testing"

	"bap-controlplane/internal/policy"
)

func syncBundle(t *testing.T, s *Server, token string) policy.Bundle {
	t.Helper()
	b, code := syncAs(t, s, token, "")
	if code != http.StatusOK {
		t.Fatalf("sync failed: %d", code)
	}
	return b
}
