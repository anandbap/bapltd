package main

import (
	"net/http/httptest"
	"net/url"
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
	r.Header.Set("X-BAP-Target-URL", target)
	authorize(r, token)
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
	cfg := withIssuer(GatewayConfig{SecretKey: secret})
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
		var asked []url.Values
		server := fakeControlPlane(t, func(form url.Values) map[string]any {
			asked = append(asked, form)
			differs := func(got, granted string) bool { return got != "" && !strings.EqualFold(got, granted) }
			if differs(form.Get("bap_action"), tc.action) || differs(form.Get("bap_resource"), tc.resource) {
				return map[string]any{"active": false, "bap_reason": "mismatch"}
			}
			return activeFor("grant-bound", "agent", "app")
		})
		token := makeTestToken(TokenClaims{GrantID: "grant-bound", Sub: "agent", AppID: "app", Action: tc.action, Resource: tc.resource}, tenantSecret)
		got := egressStatus(withIssuer(GatewayConfig{ControlPlane: server.URL, UseConsume: true}), token, "POST", boundTarget)
		if got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
		if len(asked) != 1 || asked[0].Get("bap_action") != "HTTP:POST" || asked[0].Get("bap_resource") != boundResource {
			t.Errorf("%s: consume requests %v", tc.name, asked)
		}
	}
}
