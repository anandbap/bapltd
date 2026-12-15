package tlsutil

import (
	"crypto/tls"
	"log"
	"net/http"
	"sync"
)

// Hybrid applies BAP_TRANSPORT to an outbound client; rt is nil for Go's default transport. Under
// observe (the default) rt is returned untouched. Under require-hybrid it speaks only TLS 1.3 with a
// hybrid post-quantum key exchange and sends nothing in plaintext to another host. An unknown value
// fails every request. A server started with --transport exports the flag to BAP_TRANSPORT.
func Hybrid(rt *http.Transport) http.RoundTripper {
	mode, err := ParseTransport("")
	if err == nil && mode == Observe {
		if rt == nil {
			return nil // a nil RoundTripper, so the client uses http.DefaultTransport
		}
		return rt
	}
	if rt == nil {
		return &guard{mode: mode, err: err, next: hybridDefault()}
	}
	if rt.TLSClientConfig == nil {
		rt.TLSClientConfig = &tls.Config{}
	}
	ApplyTransport(rt.TLSClientConfig, mode)
	return &guard{mode: mode, err: err, next: rt}
}

// hybridDefault is shared, so that clients made per request reuse connections.
var hybridDefault = sync.OnceValue(func() *http.Transport {
	rt := http.DefaultTransport.(*http.Transport).Clone()
	rt.TLSClientConfig = &tls.Config{}
	ApplyTransport(rt.TLSClientConfig, RequireHybrid)
	return rt
})

type guard struct {
	mode string
	err  error
	next http.RoundTripper
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	err := g.err
	if err == nil {
		err = CheckURL(g.mode, r.URL)
	}
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	res, err := g.next.RoundTrip(r)
	if err != nil {
		// Some callers discard the error, which would leave a refused handshake with no cause.
		log.Printf("[transport] %s: call to %s failed: %v", g.mode, r.URL.Host, err)
	}
	return res, err
}
