package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	boundTarget   = "https://api.github.com/repos/corp-org/repo/pulls"
	boundResource = "github://corp-org/repos/corp-org/repo/pulls"
)

func egressStatus(cfg GatewayConfig, token, method, target string) int {
	r := httptest.NewRequest(method, "/api/v1/egress/proxy", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-BAP-Target-URL", target)
	addGatewayTestEgressProof(r, token)
	w := httptest.NewRecorder()
	pepEgressGuard(cfg, handleEgressProxy)(w, r)
	return w.Code
}

type egressCase struct {
	name, action, resource string
	want                   int
}

var egressCases = []egressCase{
	{"matching grant", "HTTP:POST", boundResource, 200},
	{"another action", "HTTP:GET", boundResource, 403},
	{"another resource", "HTTP:POST", "github://corp-org/repos/corp-org/other", 403},
	{"unrelated grant", "financial.records.read", "/api/v1/financial-records", 403},
}

func TestEgressKeepsGrantBindingOffline(t *testing.T) {
	secret := "test-secret-key-egress-32-bytes!"
	cfg := GatewayConfig{SecretKey: secret}
	for _, tc := range egressCases {
		token := makeTestToken(TokenClaims{GrantID: "grant-bound", Sub: "agent", AppID: "app",
			Action: tc.action, Resource: tc.resource, Exp: time.Now().Add(time.Minute).Unix()}, secret)
		if got := egressStatus(cfg, token, "POST", boundTarget); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The stand-in control plane matches as the real one does: an empty action or resource is not
// compared. The gateway must therefore never send either empty, nor ask a second time.
func TestEgressKeepsGrantBindingWhenConsuming(t *testing.T) {
	for _, tc := range egressCases {
		var asked []map[string]string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/grants/consume" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			asked = append(asked, payload)
			differs := func(got, granted string) bool { return got != "" && !strings.EqualFold(got, granted) }
			if differs(payload["action"], tc.action) || differs(payload["resource"], tc.resource) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "mismatch"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"consumed": true, "grant_id": "grant-bound", "agent_id": "agent", "app_id": "app"})
		}))
		got := egressStatus(GatewayConfig{ControlPlane: server.URL, UseConsume: true}, "token", "POST", boundTarget)
		server.Close()
		if got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
		if len(asked) != 1 || asked[0]["action"] != "HTTP:POST" || asked[0]["resource"] != boundResource {
			t.Errorf("%s: consume requests %v", tc.name, asked)
		}
	}
}
