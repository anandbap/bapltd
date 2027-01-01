package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTheReportNeverCarriesACredential(t *testing.T) {
	file := filepath.Join(t.TempDir(), "apis.json")
	doc := `{"apis":[{"name":"orders-api","url":"http://orders.internal:9000","token_env":"ORDERS_API_TOKEN","actions":{"orders.read":["GET /orders/*"]}}]}`
	if err := os.WriteFile(file, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	apis, err := loadAPIs(file, func(string) string { return "s3cret" })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(resourceReport("https://gw.test", apis, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "ORDERS_API_TOKEN") || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("%s", raw)
	}
}

func TestTheReportIsSentWithTheGatewayToken(t *testing.T) {
	var token, body atomic.Value
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		token.Store(r.Header.Get("X-BAP-Gateway-Token"))
		body.Store(r.URL.Path + " " + string(raw))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer cp.Close()
	if err := sendReport(context.Background(), GatewayConfig{ControlPlane: cp.URL, GatewayToken: "gw-token"}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if token.Load() != "gw-token" || body.Load() != "/api/v1/gateway/resources {}" {
		t.Fatalf("%v %v", token.Load(), body.Load())
	}
}

func TestAFailedReportDoesNotStopTheGateway(t *testing.T) {
	var sent atomic.Int32
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer cp.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	reportResources(ctx, GatewayConfig{ControlPlane: cp.URL, GatewayToken: "gw-token"}, func() map[string]any { return map[string]any{} }, 20*time.Millisecond, nil)
	if sent.Load() < 2 || ctx.Err() == nil {
		t.Fatalf("sent %d times, context %v", sent.Load(), ctx.Err())
	}
}
