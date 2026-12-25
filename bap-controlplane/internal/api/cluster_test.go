package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A proof is recorded in the transaction of the running batch. A request that does not wait for the
// lock would put its record into somebody else's batch.
func TestAnUnlockedRouteRecordsNoProof(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	agent.PublicKey = base64.StdEncoding.EncodeToString(public)
	token, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	recorded := 0
	s.minter.Share(func([]byte, time.Time) (bool, error) { recorded++; return true, nil }, nil)
	s.shared = true

	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/health", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		proveHost(t, r, private, token)
		return r
	}
	s.serveAuthorized(httptest.NewRecorder(), request())
	if recorded != 1 {
		t.Fatalf("a locked route recorded %d proofs; this test needs it to record one", recorded)
	}
	w := httptest.NewRecorder()
	s.serveUnlocked(w, request())
	if recorded != 1 || w.Code != http.StatusOK {
		t.Fatalf("unlocked route: %d proofs recorded, HTTP %d", recorded-1, w.Code)
	}
}
