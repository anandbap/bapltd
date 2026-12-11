package tlsutil

import (
	"crypto/tls"
	"net/url"
	"reflect"
	"testing"
)

func TestParseTransport(t *testing.T) {
	t.Setenv(TransportEnv, "")
	if mode, err := ParseTransport(""); err != nil || mode != Observe {
		t.Fatalf("default: %q %v", mode, err)
	}
	t.Setenv(TransportEnv, RequireHybrid)
	if mode, err := ParseTransport(""); err != nil || mode != RequireHybrid {
		t.Fatalf("environment: %q %v", mode, err)
	}
	if mode, err := ParseTransport(Observe); err != nil || mode != Observe {
		t.Fatalf("flag over environment: %q %v", mode, err)
	}
	if _, err := ParseTransport("require_hybrid"); err == nil {
		t.Fatal("a misspelt value must not select a mode")
	}
}

func TestObserveLeavesTLSConfigUntouched(t *testing.T) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	ApplyTransport(cfg, Observe)
	ReportRefusals(cfg, Observe, nil)
	if !reflect.DeepEqual(cfg, &tls.Config{MinVersion: tls.VersionTLS12}) {
		t.Fatalf("observe changed the configuration: %+v", cfg)
	}
}

func TestRequireHybridRefusesTerminationInFront(t *testing.T) {
	for _, name := range hostedPlatformEnv {
		t.Setenv(name, "")
	}
	if err := CheckTermination(RequireHybrid, true); err != nil {
		t.Fatal(err)
	}
	if err := CheckTermination(RequireHybrid, false); err == nil {
		t.Fatal("started without terminating TLS")
	}
	for _, name := range hostedPlatformEnv {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "true")
			if err := CheckTermination(RequireHybrid, true); err == nil {
				t.Fatalf("started with %s set", name)
			}
			if err := CheckTermination(Observe, false); err != nil {
				t.Fatalf("observe must start: %v", err)
			}
		})
	}
}

func TestCheckURL(t *testing.T) {
	for raw, allowed := range map[string]bool{
		"https://cp.example.test": true, "http://localhost:8080": true, "http://127.0.0.1:8080": true,
		"http://[::1]:8080": true, "http://cp.example.test": false, "http://127.0.0.1.example.test": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := CheckURL(RequireHybrid, u) == nil; got != allowed {
			t.Errorf("%s allowed=%v, want %v", raw, got, allowed)
		}
		if err := CheckURL(Observe, u); err != nil {
			t.Errorf("observe refused %s: %v", raw, err)
		}
	}
}
