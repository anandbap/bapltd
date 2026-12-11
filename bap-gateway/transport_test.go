package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"bap-gateway/internal/httptransport"
)

func TestGatewayRequireHybridRefusesClassicalClientsAndAuditsKeyExchange(t *testing.T) {
	// Not t.TempDir: the audit goroutine may still hold its file when the test ends.
	state, err := os.MkdirTemp("", "bapgw-transport-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(state) })
	t.Setenv("BAP_STATE_DIR", state)
	t.Setenv("BAP_TELEMETRY_TOKEN", strings.Repeat("g", 32))
	t.Setenv("BAP_TRANSPORT", "")

	reports := make(chan string, 16)
	controlPlane := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reports <- string(body)
	}))
	defer controlPlane.Close()
	report := func() string {
		select {
		case body := <-reports:
			return body
		case <-time.After(10 * time.Second):
			t.Fatal("no audit event reached the control plane")
			return ""
		}
	}

	cfg := GatewayConfig{ControlPlane: controlPlane.URL}
	server := newGatewayServer(cfg, "", pepGuard(cfg, handleFinancialRecords), httptransport.RequireHybrid)
	ts := httptest.NewUnstartedServer(nil)
	ts.Config, ts.TLS = server, server.TLSConfig
	ts.StartTLS()
	defer ts.Close()

	client := func(groups []tls.CurveID) *http.Client {
		tlsConfig := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tlsConfig.CurvePreferences = groups
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true}}
	}
	if resp, err := client([]tls.CurveID{tls.X25519}).Get(ts.URL + "/api/v1/financial-records"); err == nil {
		resp.Body.Close()
		t.Fatal("classical client accepted")
	}
	if got := report(); !strings.Contains(got, "REFUSED HANDSHAKE") || !strings.Contains(got, `"decision":"deny"`) {
		t.Fatalf("refusal event: %s", got)
	}

	resp, err := client(nil).Get(ts.URL + "/api/v1/financial-records")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := report(); !strings.Contains(got, `"tls_key_exchange":"X25519MLKEM768"`) {
		t.Fatalf("request event lacks the key exchange: %s", got)
	}
}
