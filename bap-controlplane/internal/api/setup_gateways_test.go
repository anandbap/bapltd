package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func newGatewayKey(t *testing.T, s *Server, id string, resources ...string) string {
	t.Helper()
	w := call(s, http.MethodPost, "/api/v1/setup/gateways/keys", map[string]any{"id": id, "resources": resources}, setupAdmin)
	var out struct{ ID, Key string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.ID != id || len(out.Key) < 32 {
		t.Fatalf("new gateway key: %d %s", w.Code, w.Body.String())
	}
	return out.Key
}

func TestNewGatewayKeyIsShownOnce(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	key := newGatewayKey(t, s, "payments", "urn:bap:gateway:payments")
	got := setupGet(t, s, "gateways")
	if !strings.Contains(string(got.Data), "key_sha256") || strings.Contains(string(got.Data), key) {
		t.Fatalf("only the hash is kept: %s", got.Data)
	}
	if w := call(s, http.MethodPost, "/api/v1/setup/gateways/keys", map[string]any{"id": "payments", "resources": []string{}}, setupAdmin); w.Code != http.StatusConflict {
		t.Fatalf("a second gateway of the same name: %d", w.Code)
	}
	for _, ev := range s.auditStore.List(0) {
		if strings.Contains(ev.FullCommand+ev.Reason, key) {
			t.Fatal("the key is in the log")
		}
	}
}

func TestRevokedGatewayIsRefusedAtOnce(t *testing.T) {
	clearSetupFiles(t)
	s, token, _, audience := gatewayFixture(t)
	s.SetAdminSecurity("admin-secret-test", false)
	key := newGatewayKey(t, s, "payments", audience)
	if code, out := introspectAs(s, key, token); code != http.StatusOK || out["active"] != true {
		t.Fatalf("its own gateway: %d %v", code, out)
	}
	if w := call(s, http.MethodPost, "/api/v1/setup/gateways/payments/revoke", nil, setupAdmin); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if code, _ := introspectAs(s, key, token); code != http.StatusForbidden {
		t.Fatalf("a revoked gateway: %d", code)
	}
}

func TestSharedGatewayTokenStopsOnceAGatewayIsAdded(t *testing.T) {
	const shared = "the-old-shared-token-0123456789"
	clearSetupFiles(t)
	t.Setenv("BAP_GATEWAY_TOKEN", shared)
	s, token, _, audience := gatewayFixture(t)
	s.SetAdminSecurity("admin-secret-test", false)
	if code, _ := introspectAs(s, shared, token); code != http.StatusOK {
		t.Fatalf("the shared token on a new install: %d", code)
	}
	newGatewayKey(t, s, "payments", audience)
	if code, _ := introspectAs(s, shared, token); code != http.StatusForbidden {
		t.Fatalf("the shared token beside a registered gateway: %d", code)
	}
}
