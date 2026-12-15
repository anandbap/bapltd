package httptransport

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHybridLeavesClientsAloneUnderObserve(t *testing.T) {
	t.Setenv(TransportEnv, "")
	if got := Hybrid(nil); got != nil {
		t.Fatalf("Hybrid(nil) = %#v, want the default transport", got)
	}
	own := &http.Transport{}
	if got := Hybrid(own); got != own || own.TLSClientConfig != nil {
		t.Fatalf("the transport was changed: %#v", got)
	}
}

func TestHybridClientRefusesClassicalServersAndPlaintext(t *testing.T) {
	classical := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	classical.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	classical.StartTLS()
	defer classical.Close()

	for _, value := range []string{RequireHybrid, "require-hybird"} {
		t.Setenv(TransportEnv, value)
		client := &http.Client{Transport: Hybrid(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})}
		if res, err := client.Get(classical.URL); err == nil {
			res.Body.Close()
			t.Fatalf("%s: reached a classical-only server", value)
		}
		if res, err := (&http.Client{Transport: Hybrid(nil)}).Get("http://example.invalid/"); err == nil {
			res.Body.Close()
			t.Fatalf("%s: plaintext request was sent", value)
		}
	}
}
