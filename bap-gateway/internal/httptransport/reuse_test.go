package httptransport

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func tlsServer(tb testing.TB) (*httptest.Server, *atomic.Int64) {
	tb.Helper()
	var conns atomic.Int64
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	s.StartTLS()
	tb.Cleanup(s.Close)
	path := filepath.Join(tb.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		tb.Fatal(err)
	}
	tb.Setenv("BAP_CA_CERT", path)
	return s, &conns
}

func get(tb testing.TB, url string) {
	tb.Helper()
	resp, err := New(5 * time.Second).Get(url)
	if err != nil {
		tb.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

// Callers make a client per request. They must still share connections.
func TestClientsShareConnections(t *testing.T) {
	s, conns := tlsServer(t)
	for i := 0; i < 50; i++ {
		get(t, s.URL)
	}
	if n := conns.Load(); n > 2 {
		t.Fatalf("50 sequential requests opened %d TLS connections", n)
	}
}

func BenchmarkRequestToControlPlane(b *testing.B) {
	s, _ := tlsServer(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		get(b, s.URL)
	}
}
