package api

import (
	"encoding/json"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/types"
)

func TestConsumeRecordsTheRequestDigest(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin-digest", true)
	pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "test", AgentName: "worker", PermittedScopes: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	presenterKey, presenterPrivate := testPresenterKey(t)
	agent, err := s.registry.Enroll(pending.AgentID, "hash", presenterKey, "host", "linux", "amd64", "one")
	if err != nil {
		t.Fatal(err)
	}
	mint := func() string {
		token, _, _, err := s.minter.MintWithDetails(agent, "hash", []string{"*"}, "sess-digest", "", "", nil, "")
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	consume := func(token, resource, digest string) int {
		body, _ := json.Marshal(map[string]string{"token": token, "action": "post:/report", "resource": resource, "request_digest": digest,
			"session_id": "sess-digest", "presenter_proof": testPresenterProof(t, presenterPrivate, token, "one", "post:/report", resource, "sess-digest", digest)})
		return adminWorkspaceRequest(s, "POST", "/api/v1/grants/consume", string(body), "test-admin-digest").Code
	}
	recorded := func() []audit.Event {
		var found []audit.Event
		for _, ev := range s.auditStore.List(0) {
			if ev.Source == "grant_consume" {
				found = append(found, ev)
			}
		}
		return found
	}
	digest := "sha256:" + strings.Repeat("a1", 32)

	// A malformed digest is refused before the grant is used.
	token := mint()
	for _, bad := range []string{"sha256:abc", "sha256:" + strings.Repeat("A1", 32), "md5:" + strings.Repeat("a1", 32), digest + "\n"} {
		if code := consume(token, "/report", bad); code != 400 {
			t.Errorf("digest %q: %d, want 400", bad, code)
		}
	}
	if code := consume(token, "/report", ""); code != 200 {
		t.Fatalf("grant after refused digests: %d", code)
	}
	if got := recorded(); len(got) != 0 {
		t.Fatalf("consumption without a digest was recorded: %+v", got)
	}

	token = mint()
	if code := consume(token, "https://someone:hunter2@example.test/report?key=do-not-store", digest); code != 200 {
		t.Fatalf("consume with digest: %d", code)
	}
	// A replay is refused and records nothing further.
	if code := consume(token, "/report", digest); code != 403 {
		t.Fatalf("replay: %d", code)
	}
	got := recorded()
	if len(got) != 1 {
		t.Fatalf("recorded events: %+v", got)
	}
	ev := got[0]
	if !strings.Contains(ev.FullCommand, "request_digest="+digest) || ev.CanonicalResource != "https://example.test/report" || ev.SessionID != "sess-digest" || ev.GrantID == "" || ev.Decision != "CONSUMED" {
		t.Fatalf("event: %+v", ev)
	}
	if raw, _ := json.Marshal(ev); strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "do-not-store") {
		t.Fatalf("event kept URL secrets: %s", raw)
	}
}
