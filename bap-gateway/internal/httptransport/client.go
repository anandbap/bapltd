package httptransport

import (
	"crypto/tls"
	"crypto/x509"
	"embed"
	"net/http"
	"os"
	"sync"
	"time"
)

//go:embed certs
var certsFS embed.FS

// New shares the BAP_CA_CERT trust setting across every request in a process.
// It loads optional embedded certificates, system certificates, environment PEM secrets, and runtime paths.
func New(timeout time.Duration) *http.Client {
	mode, _ := ParseTransport("")
	key := [3]string{os.Getenv("BAP_CA_CERT"), os.Getenv("BAP_CA_CERT_PEM"), mode}
	// Callers make a client per request. Sharing the transport is what lets them reuse
	// connections instead of paying a TLS handshake each time.
	t, _ := shared.LoadOrStore(key, &caTransport{})
	return &http.Client{Timeout: timeout, Transport: t.(*caTransport)}
}

// shared holds one transport per set of trust and transport settings.
var shared sync.Map

type caTransport struct {
	once      sync.Once
	transport *http.Transport
	err       error
	mode      string
}

func (t *caTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.once.Do(func() {
		t.transport = http.DefaultTransport.(*http.Transport).Clone()
		// Nearly all traffic goes to one host, the control plane; Go's default keeps 2 idle
		// connections per host.
		t.transport.MaxIdleConnsPerHost = 100

		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}

		// 1. Append optional compiled-in Root CA if provided in private build (certs/embedded_ca.crt)
		if caData, err := certsFS.ReadFile("certs/embedded_ca.crt"); err == nil && len(caData) > 0 {
			roots.AppendCertsFromPEM(caData)
		}

		// 2. Append CA certificate from raw environment secret string (e.g. GitHub Secret / Vault / Intune)
		if pemStr := os.Getenv("BAP_CA_CERT_PEM"); pemStr != "" {
			roots.AppendCertsFromPEM([]byte(pemStr))
		}

		// 2. Also check runtime BAP_CA_CERT or local files if provided
		path := os.Getenv("BAP_CA_CERT")
		if path == "" {
			for _, cand := range []string{"bap-root-ca.crt", "controlplane-cert.pem", "../bap-root-ca.crt", "../controlplane-cert.pem", "../../controlplane-cert.pem"} {
				if _, err := os.Stat(cand); err == nil {
					path = cand
					break
				}
			}
		}
		if path != "" {
			if pem, err := os.ReadFile(path); err == nil {
				roots.AppendCertsFromPEM(pem)
			}
		}

		t.transport.TLSClientConfig = &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		}
		t.mode, t.err = ParseTransport("")
		ApplyTransport(t.transport.TLSClientConfig, t.mode)
	})
	err := t.err
	if err == nil {
		err = CheckURL(t.mode, r.URL)
	}
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return t.transport.RoundTrip(r)
}
