package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func cutAfterRevoke(t *testing.T) time.Duration {
	t.Helper()
	oldEvery := mcpRecheckEvery
	mcpRecheckEvery = 20 * time.Millisecond
	t.Cleanup(func() { mcpRecheckEvery = oldEvery })

	var revoked atomic.Bool
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"active": !revoked.Load(), "aud": "http://gw/mcp"})
	}))
	t.Cleanup(cp.Close)

	ctx, stop := watchMCPCall(context.Background(), GatewayConfig{ControlPlane: cp.URL}, "token", "http://gw/mcp")
	t.Cleanup(stop)
	select {
	case <-ctx.Done():
		t.Fatal("cut while the token was good")
	case <-time.After(100 * time.Millisecond):
	}
	revoked.Store(true)
	start := time.Now()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open")
	}
	return time.Since(start)
}

func TestOpenMCPStreamCutOnRevoke(t *testing.T) { cutAfterRevoke(t) }

func TestRevocationTimeWithinTarget(t *testing.T) {
	// The targets: 5 seconds online, 30 offline. A check takes at most the 8-second introspection
	// timeout.
	if mcpRecheckEvery > 2*time.Second || mcpOfflineLimit+mcpRecheckEvery+8*time.Second > 30*time.Second {
		t.Fatalf("configured times exceed the targets: %v, %v", mcpRecheckEvery, mcpOfflineLimit)
	}
	if took := cutAfterRevoke(t); took > 5*time.Second {
		t.Fatalf("cut after %v", took)
	}
}
