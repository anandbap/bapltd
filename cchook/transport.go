package main

// The transport setting of the hook's calls. It mirrors bap-controlplane/internal/tlsutil/transport.go:
// the modules share no code.

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

const (
	transportEnv           = "BAP_TRANSPORT"
	transportRequireHybrid = "require-hybrid"
)

// hybridTransport applies BAP_TRANSPORT to tr. Under observe (the default) tr is returned untouched.
// Under require-hybrid it speaks only TLS 1.3 with a hybrid post-quantum key exchange, and sends
// nothing in plaintext to another host. An unknown value fails every request.
func hybridTransport(tr *http.Transport) http.RoundTripper {
	value := strings.TrimSpace(os.Getenv(transportEnv))
	switch strings.ToLower(value) {
	case "", "observe":
		return tr
	case transportRequireHybrid:
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.MinVersion = tls.VersionTLS13
		tr.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
		return &hybridOnly{next: tr}
	}
	return &hybridOnly{err: fmt.Errorf("unknown %s value %q: use observe or %s", transportEnv, value, transportRequireHybrid)}
}

// defaultTransport applies BAP_TRANSPORT to a client with no TLS settings of its own. Under observe
// it is nil, so the client uses Go's default transport.
func defaultTransport() http.RoundTripper {
	if value := strings.TrimSpace(os.Getenv(transportEnv)); value == "" || strings.EqualFold(value, "observe") {
		return nil
	}
	return strictDefault()
}

// strictDefault is shared, so that clients made per event reuse connections.
var strictDefault = sync.OnceValue(func() http.RoundTripper {
	return hybridTransport(http.DefaultTransport.(*http.Transport).Clone())
})

type hybridOnly struct {
	next http.RoundTripper
	err  error
}

func (h *hybridOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	err := h.err
	if host := r.URL.Hostname(); err == nil && r.URL.Scheme == "http" {
		if ip := net.ParseIP(host); !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			err = fmt.Errorf("transport=%s refuses plaintext HTTP to %s", transportRequireHybrid, host)
		}
	}
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return h.next.RoundTrip(r)
}
