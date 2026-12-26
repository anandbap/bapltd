package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
)

func TestRegistrationAnswersWithADecisionAndFilesOnlyWhenAsked(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	host, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	register := func(name, fingerprint string, ask bool) (int, map[string]any) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"definition": name, "fingerprint": fingerprint, "program": name,
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof, "request_approval": ask, "kind": "script",
			"local_id": "local:wkstn-1/" + name + "/1234"})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/register", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+host)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	expect := func(name, fingerprint string, ask bool, decision string) string {
		t.Helper()
		code, out := register(name, fingerprint, ask)
		if code != http.StatusForbidden || out["decision"] != decision {
			t.Fatalf("%s ask=%v: %d %v, want %s", name, ask, code, out, decision)
		}
		id, _ := out["request_id"].(string)
		return id
	}

	expect("claude", "v1", false, "unknown")
	if n := len(s.policyStore.AgentApprovals()); n != 0 {
		t.Fatalf("answering no left %d request(s)", n)
	}
	id := expect("claude", "v1", true, "pending")
	if again := expect("claude", "v1", false, "pending"); again != id || len(s.policyStore.AgentApprovals()) != 1 {
		t.Fatalf("a second launch filed again: %s %s", id, again)
	}
	if got := s.policyStore.AgentApprovals()[0].LocalID; got != "local:wkstn-1/claude/1234" {
		t.Fatalf("local id: %q", got)
	}

	// Approved under another role name, the program that asks as "claude" still matches.
	if _, err := s.policyStore.DecideAgentApproval(id, "approve", 3, "assistant", true); err != nil {
		t.Fatal(err)
	}
	if code, out := register("claude", "v1", false); code != http.StatusOK || out["definition"] != "assistant" {
		t.Fatalf("relaunch after approval: %d %v", code, out)
	}
	until := s.policyStore.AgentRoles()[0].Until
	if d := time.Until(until); d < 80*24*time.Hour || d > 100*24*time.Hour {
		t.Fatalf("role created for 3 months expires %s", until)
	}

	// An expired role trusts nobody.
	if err := s.policyStore.PutAgentRole(policy.AgentRole{Name: "assistant", Until: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	expect("claude", "v1", false, "pending")

	if _, err := s.policyStore.DecideAgentApproval(id, "block", 0, "", false); err != nil {
		t.Fatal(err)
	}
	expect("claude", "v1", true, "blocked")

	for i := 0; i < 20; i++ {
		expect(fmt.Sprintf("tool-%d", i), "v1", true, "pending")
	}
	if code, out := register("one-too-many", "v1", true); code != http.StatusForbidden || out["decision"] != nil {
		t.Fatalf("a 21st pending request: %d %v", code, out)
	}
}

// A local ID is only a note on the request. It cannot pose as an identity, and it earns none.
func TestALocalIDIsNeverAnIdentity(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("admin-secret-test", true)
	host, _ := enroll(t, s, "workstation", "wkstn-1", "asset")
	register := func(localID string) (int, map[string]any) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		proof, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/api/v1/instances/register", host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"definition": "tool", "fingerprint": "v1", "program": "tool",
			"public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof, "request_approval": true, "local_id": localID, "kind": "script"})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/register", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+host)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	for name, localID := range map[string]string{
		"a SPIFFE ID": "spiffe://bap.local/role/tool/session/1",
		"no prefix":   "wkstn-1/tool/1",
		"too long":    "local:" + strings.Repeat("x", 300),
	} {
		if code, out := register(localID); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if n := len(s.policyStore.AgentApprovals()); n != 0 {
		t.Fatalf("a refused local ID left %d request(s)", n)
	}

	code, out := register("local:wkstn-1/tool/1")
	if code != http.StatusForbidden || out["decision"] != "pending" || out["instance_id"] != nil {
		t.Fatalf("waiting for approval: %d %v", code, out)
	}
}
