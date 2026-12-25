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

// MockTransport allows in-memory test mocks to intercept requests without network sockets.
var MockTransport http.RoundTripper

// New shares the BAP_CA_CERT trust setting across every request in a process.
// It loads optional embedded certificates, system certificates, environment PEM secrets, and runtime paths.
func New(timeout time.Duration) *http.Client {
	if MockTransport != nil {
		return &http.Client{Timeout: timeout, Transport: &identityTransport{next: MockTransport}, CheckRedirect: identityRedirect}
	}
	return &http.Client{Timeout: timeout, Transport: &identityTransport{next: &caTransport{}}, CheckRedirect: identityRedirect}
}

// Trust is New's certificate and transport-mode handling without the workstation identity that New
// adds to requests, for a caller that authenticates its own.
func Trust() http.RoundTripper { return &caTransport{} }

type caTransport struct {
	once      sync.Once
	transport *http.Transport
	err       error
	mode      string
}

func (t *caTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.once.Do(func() {
		t.transport = http.DefaultTransport.(*http.Transport).Clone()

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
		t.mode, t.err = transportMode()
		applyTransport(t.transport.TLSClientConfig, t.mode)
	})
	err := t.err
	if err == nil {
		err = checkURL(t.mode, r.URL)
	}
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	hostname := r.URL.Hostname()
	// BAP-930: TLS verification is skipped for loopback only. The former BAP_INSECURE_SKIP_VERIFY
	// environment override (any host) was removable by anything able to prefix a command, so it is gone.
	isLocal := hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
	if isLocal && (r.URL.Scheme == "https") {
		localTransport := t.transport.Clone()
		localTransport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
		}
		applyTransport(localTransport.TLSClientConfig, t.mode)
		return localTransport.RoundTrip(r)
	}
	return t.transport.RoundTrip(r)
}
