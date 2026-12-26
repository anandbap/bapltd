package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
)

func TestOnlyTheAgentsOwnKeyEndsIt(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	hostToken, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	call := func(path string, key ed25519.PrivateKey, body map[string]any) (int, string) {
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+path, hostToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if path == "/api/v1/instances/register" {
			body["proof"] = proof
		}
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+hostToken)
		r.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	approveProgram(t, s, "codex", "fp-codex")
	code, out := call("/api/v1/instances/register", key, map[string]any{
		"fingerprint": "fp-codex", "definition": "codex", "public_key": base64.StdEncoding.EncodeToString(pub)})
	var in struct {
		ID string `json:"instance_id"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(out), &in) != nil {
		t.Fatalf("register: %d %s", code, out)
	}

	if code, out := call("/api/v1/instances/end", other, map[string]any{"instance_id": in.ID}); code != http.StatusUnauthorized || !s.instances.Usable(in.ID) {
		t.Fatalf("another key ended the agent: %d %s", code, out)
	}
	if code, out := call("/api/v1/instances/end", key, map[string]any{"instance_id": in.ID}); code != http.StatusOK {
		t.Fatalf("end: %d %s", code, out)
	}
	if got, _ := s.instances.Get(in.ID); s.instances.Usable(in.ID) || got.Status != "ended" {
		t.Errorf("after its agent exited the instance is %q", got.Status)
	}
}
