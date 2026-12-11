package main

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHookClientRequireHybrid(t *testing.T) {
	classical := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	classical.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	classical.Config.ErrorLog = log.New(io.Discard, "", 0)
	classical.StartTLS()
	defer classical.Close()
	t.Setenv("BAP_CA_CERT_PEM", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: classical.Certificate().Raw})))

	get := func(mode, url string) error {
		t.Setenv(transportEnv, mode)
		resp, err := getHTTPClient().Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get("", classical.URL); err != nil {
		t.Fatalf("observe: %v", err)
	}
	if err := get(transportRequireHybrid, classical.URL); err == nil {
		t.Fatal("require-hybrid connected with a classical key exchange")
	}
	if err := get(transportRequireHybrid, "http://cp.example.invalid/"); err == nil {
		t.Fatal("require-hybrid sent plaintext to another host")
	}
	if err := get("require_hybrid", classical.URL); err == nil {
		t.Fatal("a misspelt value must fail the request")
	}
}
