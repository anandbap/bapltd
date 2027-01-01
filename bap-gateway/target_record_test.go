package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The secrets a test target carries. None may reach a log line or an audit event.
var targetSecrets = []string{"hunter2", "path-secret", "query-secret"}

func TestEgressLogsAndAuditLeaveSecretsOut(t *testing.T) {
	// The audit goroutine also writes a file, possibly after the test, so removal is best effort.
	state, err := os.MkdirTemp("", "gateway-audit-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(state) })
	t.Setenv("BAP_STATE_DIR", state)
	t.Setenv("BAP_TELEMETRY_TOKEN", strings.Repeat("t", 40))

	events := make(chan string, 4)
	controlPlane := httptest.NewServer(issuerHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/audit/ingest" {
			raw, _ := io.ReadAll(r.Body)
			events <- string(raw)
			return
		}
		// A refusal that repeats the resource, as the control plane's does.
		raw, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(raw)
	}))
	t.Cleanup(controlPlane.Close)

	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	const generic = "https://someone:hunter2@example.test/hooks/path-secret?key=query-secret"
	for _, tc := range []struct {
		name, target, resource string
		scopes                 []string // defaults to everything
		consume, anonymous     bool
		status                 int
		kept                   string
	}{
		{name: "no grant", target: generic, anonymous: true, status: 401, kept: "https://example.test"},
		{name: "permitted", target: generic, status: 200, kept: "https://example.test"},
		{name: "grant for another resource", target: generic, resource: "example.test/other", status: 403, kept: "resource mismatch"},
		{name: "grant whose scopes do not cover it", target: generic, scopes: []string{"HTTP:*"}, status: 403, kept: "grant scope does not authorize the requested resource"},
		{name: "refused by the control plane", target: generic, consume: true, status: 403, kept: "control plane rejected grant (HTTP 403)"},
		{name: "unapproved organization", target: "https://api.github.com/repos/attacker-org/repo?access_token=query-secret", status: 403, kept: "github://attacker-org/repos/attacker-org/repo"},
		{name: "webhook", target: "https://hooks.slack.com/services/T-CORP-WORKSPACE/B1/path-secret", status: 200, kept: "slack://T-CORP-WORKSPACE/services/T-CORP-WORKSPACE/B1"},
		{name: "refused Slack address", target: "https://hooks.slack.com/triggers/T1/path-secret", status: 403, kept: "https://hooks.slack.com"},
		{name: "address without a scheme", target: "example.test/path-secret?key=query-secret", status: 403, kept: "[target withheld]"},
	} {
		logged.Reset()
		cfg := withIssuer(GatewayConfig{ControlPlane: controlPlane.URL, SecretKey: tenantSecret, UseConsume: tc.consume})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/proxy", nil)
		r.Header.Set("X-BAP-Target-URL", tc.target)
		if tc.scopes == nil {
			tc.scopes = []string{"*"}
		}
		if !tc.anonymous {
			authorize(r, makeTestToken(TokenClaims{GrantID: "grant-record " + tc.name, Sub: "agent", AppID: "app",
				Scopes: tc.scopes, Resource: tc.resource, Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret))
		}
		w := httptest.NewRecorder()
		pepEgressGuard(cfg, handleEgressProxy)(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s: status %d, want %d: %s", tc.name, w.Code, tc.status, w.Body.String())
		}
		// A dispatched call is recorded twice, before and after, and the two may arrive in either order.
		want := 1
		if tc.status == http.StatusOK {
			want = 2
		}
		var event string
		for range want {
			select {
			case one := <-events:
				event += one
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: no audit event", tc.name)
			}
		}
		for sink, text := range map[string]string{"log": logged.String(), "audit event": event} {
			for _, secret := range targetSecrets {
				if strings.Contains(text, secret) {
					t.Errorf("%s: %s holds %q: %s", tc.name, sink, secret, text)
				}
			}
		}
		if !strings.Contains(logged.String()+event, tc.kept) {
			t.Errorf("%s: %q is recorded nowhere: %s %s", tc.name, tc.kept, logged.String(), event)
		}
	}
}
