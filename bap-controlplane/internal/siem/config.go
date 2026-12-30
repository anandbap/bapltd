package siem

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Confirmation is what the receiver told BAP about a batch.
type Confirmation string

const (
	Indexed  Confirmation = "indexed"  // the receiver says it indexed the batch
	Accepted Confirmation = "accepted" // the receiver answered that it took the batch
	None     Confirmation = "none"     // the protocol has no answer
)

// Sender hands one batch to a receiver. An error means the batch must be sent again.
type Sender interface {
	Send(ctx context.Context, records []Record) (Confirmation, error)
}

// Config is one receiver. Destination names it in the delivery table.
type Config struct {
	Destination string
	Sender      Sender
}

// FromEnv reads BAP_SIEM_URL, BAP_SIEM_TOKEN and BAP_SIEM_CA_FILE. It returns nil without a URL.
// Errors never repeat the URL, which may hold a password.
func FromEnv(getenv func(string) string) (*Config, error) {
	raw := strings.TrimSpace(getenv("BAP_SIEM_URL"))
	token := strings.TrimSpace(getenv("BAP_SIEM_TOKEN"))
	ca := strings.TrimSpace(getenv("BAP_SIEM_CA_FILE"))
	if raw == "" {
		if token != "" || ca != "" {
			return nil, errors.New("BAP_SIEM_TOKEN or BAP_SIEM_CA_FILE is set without BAP_SIEM_URL")
		}
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("BAP_SIEM_URL is not a URL with a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("BAP_SIEM_URL must not hold user info, a query or a fragment")
	}
	var roots *x509.CertPool
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("BAP_SIEM_CA_FILE: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("BAP_SIEM_CA_FILE holds no certificate")
		}
	}
	destination := strings.TrimRight(raw, "/")
	switch u.Scheme {
	case "https", "http":
		ip := net.ParseIP(u.Hostname())
		if u.Scheme == "http" && !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("BAP_SIEM_URL may use http only for this machine; use https")
		}
		if token == "" {
			return nil, errors.New("BAP_SIEM_TOKEN is required for an HTTP Event Collector")
		}
		return &Config{Destination: destination, Sender: newHEC(destination, token, roots)}, nil
	case "syslog+tls":
		if token != "" {
			return nil, errors.New("BAP_SIEM_TOKEN is not used by syslog")
		}
		port := u.Port()
		if port == "" {
			port = "6514"
		}
		sender, err := newSyslogTLS(u.Hostname(), port, roots)
		if err != nil {
			return nil, err
		}
		return &Config{Destination: destination, Sender: sender}, nil
	}
	return nil, errors.New("BAP_SIEM_URL must start with https:// or syslog+tls://")
}
