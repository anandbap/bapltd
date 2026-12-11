package tlsutil

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// The transport setting says which TLS key exchanges a BAP process accepts. Observe (the default)
// keeps Go's defaults and only records what was negotiated. RequireHybrid accepts TLS 1.3 with a
// hybrid post-quantum group and nothing else.
const (
	TransportEnv  = "BAP_TRANSPORT"
	Observe       = "observe"
	RequireHybrid = "require-hybrid"
	// upstreamEnv lets a deployment declare a TLS terminator that cannot be detected.
	upstreamEnv = "BAP_TLS_TERMINATED_UPSTREAM"
)

// hostedPlatformEnv names variables set by platforms that terminate TLS in front of the process.
var hostedPlatformEnv = []string{"RENDER", "RENDER_EXTERNAL_URL", "DYNO", "K_SERVICE", upstreamEnv}

// HybridGroups returns the hybrid post-quantum key exchanges. Pure MLKEM1024 is not hybrid.
func HybridGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// ParseTransport resolves the setting: the flag value, else BAP_TRANSPORT, else observe. An unknown
// value is an error, so that a typing mistake never turns enforcement off.
func ParseTransport(flagValue string) (string, error) {
	value := strings.TrimSpace(flagValue)
	if value == "" {
		value = strings.TrimSpace(os.Getenv(TransportEnv))
	}
	switch strings.ToLower(value) {
	case "", Observe:
		return Observe, nil
	case RequireHybrid:
		return RequireHybrid, nil
	}
	return "", fmt.Errorf("unknown transport setting %q: use %s or %s", value, Observe, RequireHybrid)
}

// CheckTermination refuses require-hybrid when this process would not be the one terminating TLS,
// because it could then neither enforce nor see the key exchange the client used.
func CheckTermination(mode string, servesTLS bool) error {
	if mode != RequireHybrid {
		return nil
	}
	if !servesTLS {
		return fmt.Errorf("transport=%s needs this process to terminate TLS: configure a certificate and key", RequireHybrid)
	}
	for _, name := range hostedPlatformEnv {
		if os.Getenv(name) != "" {
			return fmt.Errorf("transport=%s refused: %s is set, so TLS is terminated in front of this process; use transport=%s", RequireHybrid, name, Observe)
		}
	}
	return nil
}

// ApplyTransport restricts cfg for require-hybrid and leaves it untouched otherwise. It applies to
// resumed sessions too: a TLS 1.3 resumption still runs a key exchange from CurvePreferences.
func ApplyTransport(cfg *tls.Config, mode string) {
	if mode != RequireHybrid {
		return
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = HybridGroups()
}

// CheckURL refuses plaintext HTTP to another host under require-hybrid. Loopback traffic stays on
// this machine and is allowed.
func CheckURL(mode string, u *url.URL) error {
	if mode != RequireHybrid || u.Scheme != "http" {
		return nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("transport=%s refuses plaintext HTTP to %s", RequireHybrid, host)
}

// Refusals are reported at most once per address and minute, and to a bounded number of addresses,
// so that unauthenticated clients cannot flood the log or the audit ledger.
const maxReportsPerMinute = 60

// ReportRefusals calls report for ClientHellos that cfg is going to refuse under require-hybrid.
// The handshake itself is refused by crypto/tls, from the restrictions ApplyTransport set.
func ReportRefusals(cfg *tls.Config, mode string, report func(remote, offered string)) {
	if mode != RequireHybrid {
		return
	}
	var (
		mu         sync.Mutex
		window     time.Time
		seen       = map[string]bool{}
		suppressed int
	)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hybrid := slices.ContainsFunc(hello.SupportedCurves, func(c tls.CurveID) bool {
			return slices.Contains(HybridGroups(), c)
		})
		if hybrid && slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			return nil, nil
		}
		remote := "unknown"
		if hello.Conn != nil {
			remote = hello.Conn.RemoteAddr().String()
			if host, _, err := net.SplitHostPort(remote); err == nil {
				remote = host
			}
		}
		mu.Lock()
		if now := time.Now(); now.Sub(window) >= time.Minute {
			window, seen = now, map[string]bool{}
		}
		if seen[remote] || len(seen) >= maxReportsPerMinute {
			suppressed++
			mu.Unlock()
			return nil, nil
		}
		seen[remote] = true
		skipped := suppressed
		suppressed = 0
		mu.Unlock()

		versions := make([]string, 0, len(hello.SupportedVersions))
		for _, v := range hello.SupportedVersions {
			versions = append(versions, tls.VersionName(v))
		}
		groups := make([]string, 0, len(hello.SupportedCurves))
		for _, g := range hello.SupportedCurves {
			groups = append(groups, g.String())
		}
		offered := fmt.Sprintf("versions=%s groups=%s", strings.Join(versions, ","), strings.Join(groups, ","))
		log.Printf("[transport] REFUSED: client %s offers no hybrid TLS 1.3 key exchange (%s); %d earlier refusals not logged", remote, offered, skipped)
		if report != nil {
			report(remote, offered)
		}
		return nil, nil
	}
}
