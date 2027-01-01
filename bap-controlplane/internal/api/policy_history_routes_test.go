package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/pkg/types"
)

func historyServer(t *testing.T) *Server {
	t.Helper()
	// A cookie counts only while admin sign-in is on.
	t.Setenv("BAP_ADMIN_EMAILS", "pat@example.test")
	s := auditedFixture(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	return s
}

type historyReply struct {
	CurrentVersion uint64 `json:"current_version"`
	KillSwitch     bool   `json:"kill_switch"`
	Versions       []struct {
		Version uint64 `json:"version"`
		Cedar   string `json:"policy_cedar"`
		By      string `json:"by"`
		Reason  string `json:"reason"`
	} `json:"versions"`
}

func policyHistory(t *testing.T, s *Server, who map[string]string) historyReply {
	t.Helper()
	code, body := as(s, who, http.MethodGet, "/api/v1/policy/history", nil)
	var out historyReply
	if code != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("history: %d %s", code, body)
	}
	return out
}

func publish(t *testing.T, s *Server, who map[string]string, cedar string) {
	t.Helper()
	code, body := as(s, who, http.MethodPost, "/api/v1/policies/cedar/deploy", map[string]any{"policy_cedar": cedar, "reason": "tighten"})
	if code != http.StatusOK {
		t.Fatalf("deploy: %d %s", code, body)
	}
}

func TestDeployRecordsTheRealAdmin(t *testing.T) {
	s := historyServer(t)
	publish(t, s, cookieFor(s, roleAdmin), "forbid(principal, action, resource);")
	found := false
	for _, e := range s.auditStore.List(100) {
		if strings.Contains(e.Reason, "DEPLOY_POLICY") {
			found = true
			if !strings.Contains(e.Reason, "pat@example.test") || strings.Contains(e.Reason, "system-admin") {
				t.Fatalf("audit line: %s", e.Reason)
			}
		}
	}
	if !found {
		t.Fatal("no audit line for the deploy")
	}
}

func TestHistoryAndRestoreRoutes(t *testing.T) {
	s := historyServer(t)
	admin := cookieFor(s, roleAdmin)
	before := policyHistory(t, s, admin)
	first := before.Versions[0]
	publish(t, s, admin, "forbid(principal, action, resource);")
	now := policyHistory(t, s, admin)
	if len(now.Versions) != len(before.Versions)+1 || now.Versions[0].By != "pat@example.test" || now.Versions[0].Reason != "tighten" {
		t.Fatalf("%+v", now)
	}

	restore := map[string]any{"version": first.Version, "expected_version": now.CurrentVersion, "reason": "too strict"}
	if code, _ := as(s, cookieFor(s, roleViewer), http.MethodPost, "/api/v1/policy/restore", restore); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("a viewer restored: %d", code)
	}
	policyHistory(t, s, cookieFor(s, roleViewer))
	noReason := map[string]any{"version": first.Version, "expected_version": now.CurrentVersion, "reason": "  "}
	if code, _ := as(s, admin, http.MethodPost, "/api/v1/policy/restore", noReason); code != http.StatusBadRequest {
		t.Fatalf("no reason: %d", code)
	}
	code, body := as(s, admin, http.MethodPost, "/api/v1/policy/restore", restore)
	if code != http.StatusOK || s.policyStore.GetBundle().PolicyCedar != first.Cedar {
		t.Fatalf("restore: %d %s", code, body)
	}
	if code, body := as(s, admin, http.MethodPost, "/api/v1/policy/restore", restore); code != http.StatusConflict || !strings.Contains(body, "reload") {
		t.Fatalf("a second restore from the same view: %d %s", code, body)
	}
	gone := map[string]any{"version": 9999, "expected_version": s.policyStore.GetBundle().Version, "reason": "x"}
	if code, _ := as(s, admin, http.MethodPost, "/api/v1/policy/restore", gone); code != http.StatusNotFound {
		t.Fatalf("a version that is not kept: %d", code)
	}
}
