package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

const previewDoc = `{"openapi":"3.0.0","info":{"title":"Orders"},"paths":{
  "/orders/{id}":{"get":{}},"/orders/{id}/refund":{"post":{}},"/files/{name}.json":{"get":{}}}}`

func previewBody(name, url, doc string) map[string]any {
	return map[string]any{"name": name, "url": url, "secret_name": "ORDERS_TOKEN", "openapi": doc}
}

func TestPreviewListsActionsAndSavesNothing(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	w := call(s, http.MethodPost, "/api/v1/setup/apis/preview", previewBody("orders", "https://orders.internal", previewDoc), setupAdmin)
	var out struct {
		API     setupAPI `json:"api"`
		Skipped []string `json:"skipped"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if out.API.Name != "orders" || len(out.API.Actions["orders.refund"]) != 1 || len(out.Skipped) != 1 {
		t.Fatalf("%+v", out)
	}
	if got := setupGet(t, s, "apis"); got.Version != 0 {
		t.Fatalf("preview saved something: %+v", got)
	}
}

func TestPreviewRefusals(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	for name, body := range map[string]map[string]any{
		"too large":     previewBody("orders", "https://orders.internal", previewDoc+strings.Repeat(" ", 1<<20)),
		"plain http":    previewBody("orders", "http://orders.internal", previewDoc),
		"reserved name": previewBody("health", "https://orders.internal", previewDoc),
		"not openapi":   previewBody("orders", "https://orders.internal", "openapi: 3.0.0"),
	} {
		if w := call(s, http.MethodPost, "/api/v1/setup/apis/preview", body, setupAdmin); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := call(s, http.MethodPost, "/api/v1/setup/apis/preview", previewBody("orders", "http://127.0.0.1:9000", previewDoc), setupAdmin); w.Code != http.StatusOK {
		t.Errorf("localhost: %d %s", w.Code, w.Body.String())
	}
}

func TestCheckACallUsesTheRealRules(t *testing.T) {
	clearSetupFiles(t)
	s, _ := newSettingsServer(t, t.TempDir())
	if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true, Rules: []policy.GrantRule{
		{AgentType: "support", Action: "orders.refund", Resource: "/orders/*", Months: 1}}}); err != nil {
		t.Fatal(err)
	}
	rules := map[string]any{"rules": []any{map[string]any{"action": "orders.refund",
		"fields": map[string]any{"amount": map[string]any{"type": "number", "max": 100}}}}}
	if w := setupPut(s, "call_rules", 0, rules); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	check := func(agent string, amount int) (string, string) {
		t.Helper()
		w := call(s, http.MethodPost, "/api/v1/setup/check", map[string]any{"agent": agent, "action": "orders.refund",
			"resource": "/orders/7/refund", "fields": map[string]any{"amount": amount}}, setupAdmin)
		var out struct {
			Decision string   `json:"decision"`
			Reasons  []string `json:"reasons"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return out.Decision, strings.Join(out.Reasons, " ")
	}
	if d, why := check("support", 50); d != "allow" {
		t.Errorf("within the limit: %s %s", d, why)
	}
	if d, why := check("support", 500); d != "refuse" || !strings.Contains(why, "limit") {
		t.Errorf("over the limit: %s %s", d, why)
	}
	if d, why := check("other", 50); d != "refuse" {
		t.Errorf("another agent: %s %s", d, why)
	}
}
