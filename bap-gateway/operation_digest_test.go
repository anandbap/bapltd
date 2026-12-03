package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func digestOf(t *testing.T, method, target, contentType, body string, extra ...string) string {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	digest, err := digestRequest(r, extra...)
	if err != nil {
		t.Fatal(err)
	}
	if left, err := io.ReadAll(r.Body); err != nil || string(left) != body {
		t.Fatalf("body after digest: %d bytes, %v", len(left), err)
	}
	return digest
}

func TestRequestDigestChangesWithEveryPart(t *testing.T) {
	base := digestOf(t, "POST", "/api/v1/core-banking/transfer?account=1", "application/json", `{"amount":1}`)
	if !strings.HasPrefix(base, "sha256:") || len(base) != len("sha256:")+64 {
		t.Fatalf("digest form: %q", base)
	}
	if again := digestOf(t, "POST", "/api/v1/core-banking/transfer?account=1", "application/json", `{"amount":1}`); again != base {
		t.Fatalf("the same request digested differently: %s %s", base, again)
	}
	for name, other := range map[string]string{
		"method":       digestOf(t, "PUT", "/api/v1/core-banking/transfer?account=1", "application/json", `{"amount":1}`),
		"path":         digestOf(t, "POST", "/api/v1/core-banking/transfers?account=1", "application/json", `{"amount":1}`),
		"query":        digestOf(t, "POST", "/api/v1/core-banking/transfer?account=2", "application/json", `{"amount":1}`),
		"content type": digestOf(t, "POST", "/api/v1/core-banking/transfer?account=1", "text/plain", `{"amount":1}`),
		"body":         digestOf(t, "POST", "/api/v1/core-banking/transfer?account=1", "application/json", `{"amount":2}`),
		"extra":        digestOf(t, "POST", "/api/v1/core-banking/transfer?account=1", "application/json", `{"amount":1}`, "target"),
	} {
		if other == base {
			t.Errorf("changing the %s kept the digest", name)
		}
	}
	// Moving bytes between neighbouring parts is a different request.
	if operationDigest([]byte("ab"), []byte("c")) == operationDigest([]byte("a"), []byte("bc")) {
		t.Error("part boundaries are not covered")
	}
}

func TestOversizedBodyGetsNoDigestAndIsForwardedWhole(t *testing.T) {
	if got := digestOf(t, "POST", "/api/v1/financial-records", "", strings.Repeat("a", maxDigestBody+100)); got != "" {
		t.Fatalf("oversized body was digested: %s", got)
	}
	if got := digestOf(t, "POST", "/api/v1/financial-records", "", strings.Repeat("a", maxDigestBody)); got == "" {
		t.Fatal("body at the limit was not digested")
	}
}

func TestOversizedRequestCannotSkipPresenterBinding(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/orders/101/shipment-status", strings.NewReader(strings.Repeat("x", maxDigestBody+1)))
	r.Header.Set("Authorization", "Bearer synthetic-grant")
	w := httptest.NewRecorder()
	contacted := false
	pepGuard(GatewayConfig{UseConsume: true}, func(http.ResponseWriter, *http.Request) { contacted = true })(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || contacted {
		t.Fatalf("oversized unbound request: status=%d backend=%t", w.Code, contacted)
	}
}

type consumeRecorder struct {
	calls    int
	payloads []map[string]string
}

func (c *consumeRecorder) server(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/grants/consume" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		c.calls++
		c.payloads = append(c.payloads, payload)
		writeJSON(w, http.StatusOK, map[string]any{"consumed": true, "grant_id": "grant-1", "agent_id": "agent-1", "app_id": "app-1"})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestGuardSendsItsOwnDigestWithTheConsumption(t *testing.T) {
	recorder := &consumeRecorder{}
	cfg := GatewayConfig{ControlPlane: recorder.server(t).URL, UseConsume: true}
	var forwarded string
	guard := pepGuard(cfg, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		forwarded = string(raw)
	})
	body := `{"amount":5}`
	r := httptest.NewRequest("POST", "/api/v1/core-banking/transfer", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer token")
	r.Header.Set("Content-Type", "application/json")
	// A client cannot choose the digest.
	r.Header.Set("X-BAP-Request-Digest", "sha256:"+strings.Repeat("0", 64))
	w := httptest.NewRecorder()
	guard(w, r)

	want := digestOf(t, "POST", "/api/v1/core-banking/transfer", "application/json", body)
	if w.Code != 200 || recorder.calls != 1 || recorder.payloads[0]["request_digest"] != want {
		t.Fatalf("status %d, consumptions %v, want digest %s", w.Code, recorder.payloads, want)
	}
	if forwarded != body {
		t.Fatalf("forwarded body %q", forwarded)
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (failingBody) Close() error             { return nil }

func TestUnreadableBodyDoesNotUseTheGrant(t *testing.T) {
	recorder := &consumeRecorder{}
	cfg := GatewayConfig{ControlPlane: recorder.server(t).URL, UseConsume: true}
	reached := false
	next := func(w http.ResponseWriter, r *http.Request) { reached = true }
	for name, guard := range map[string]http.HandlerFunc{"resource": pepGuard(cfg, next), "egress": pepEgressGuard(cfg, next)} {
		r := httptest.NewRequest("POST", "/api/v1/egress/proxy", failingBody{})
		r.Header.Set("Authorization", "Bearer token")
		r.Header.Set("X-BAP-Target-URL", "https://api.github.com/repos/corp-org/repo")
		w := httptest.NewRecorder()
		guard(w, r)
		if w.Code != 400 || recorder.calls != 0 || reached {
			t.Errorf("%s: status %d, consumptions %d, forwarded %v", name, w.Code, recorder.calls, reached)
		}
	}
}
