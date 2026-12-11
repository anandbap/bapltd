package httptransport

// The transport setting of the edge's calls. It mirrors bap-controlplane/internal/tlsutil/transport.go:
// the modules share no code.

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

const (
	TransportEnv  = "BAP_TRANSPORT"
	Observe       = "observe"
	RequireHybrid = "require-hybrid"
)

// transportMode reads BAP_TRANSPORT. An unknown value is an error, so that a typing mistake never
// turns enforcement off.
func transportMode() (string, error) {
	value := strings.TrimSpace(os.Getenv(TransportEnv))
	switch strings.ToLower(value) {
	case "", Observe:
		return Observe, nil
	case RequireHybrid:
		return RequireHybrid, nil
	}
	return "", fmt.Errorf("unknown %s value %q: use %s or %s", TransportEnv, value, Observe, RequireHybrid)
}

// applyTransport restricts cfg to TLS 1.3 with a hybrid post-quantum key exchange under
// require-hybrid, and leaves it untouched otherwise.
func applyTransport(cfg *tls.Config, mode string) {
	if mode != RequireHybrid {
		return
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// checkURL refuses plaintext HTTP to another host under require-hybrid. Loopback traffic stays on
// this machine and is allowed.
func checkURL(mode string, u *url.URL) error {
	if mode != RequireHybrid || u.Scheme != "http" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("transport=%s refuses plaintext HTTP to %s", RequireHybrid, host)
}
