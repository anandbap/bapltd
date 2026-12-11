package httptransport

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientRequireHybrid(t *testing.T) {
	// Loopback HTTPS, so this also covers the branch that skips certificate verification.
	classical := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	classical.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	classical.Config.ErrorLog = log.New(io.Discard, "", 0)
	classical.StartTLS()
	defer classical.Close()
	hybrid := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer hybrid.Close()

	get := func(mode, url string) (*http.Response, error) {
		t.Setenv(TransportEnv, mode)
		resp, err := New(5 * time.Second).Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return resp, err
	}
	if _, err := get("", classical.URL); err != nil {
		t.Fatalf("observe: %v", err)
	}
	if _, err := get(RequireHybrid, classical.URL); err == nil {
		t.Fatal("require-hybrid connected with a classical key exchange")
	}
	resp, err := get(RequireHybrid, hybrid.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %s %s", tls.VersionName(resp.TLS.Version), resp.TLS.CurveID)
	}
	if _, err := get(RequireHybrid, "http://cp.example.invalid/"); err == nil {
		t.Fatal("require-hybrid sent plaintext to another host")
	}
	if _, err := get("require_hybrid", hybrid.URL); err == nil {
		t.Fatal("a misspelt value must fail the request")
	}
}
