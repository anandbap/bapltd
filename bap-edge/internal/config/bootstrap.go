package config

import (
	"bap-edge/internal/httptransport"
	"bap-edge/internal/policystore"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultCloudControlPlaneURL = "https://bap-controlplane.onrender.com"
	DefaultLocalHTTPSURL        = "https://localhost:8443"
	DefaultLocalHTTPURL         = "http://localhost:8080"
)

var (
	ErrNoPolicyAvailable = errors.New("policy.cedar not available: control plane unreachable (https://bap-controlplane.onrender.com failed after 30s cold-start budget, local 8443 and 8080 offline) and no local policy found. bapedge cannot start")

	// DevOverrideActive is wired by cmd (like authz.DevOverrideActive) so the integrity gate can
	// honor the human-activated developer override without importing cmd.
	DevOverrideActive func() bool

	// DefaultProbeTransport allows in-memory test mocks without creating OS loopback sockets.
	DefaultProbeTransport http.RoundTripper
)

// BootstrapResult captures the outcome of the zero-trust cascading control plane discovery.
type BootstrapResult struct {
	Cached       bool   `json:"cached,omitempty"`
	ActiveURL    string `json:"active_url"`
	Connected    bool   `json:"connected"`
	DegradedMode bool   `json:"degraded_mode"`
	PolicyPath   string `json:"policy_path"`
	PolicyDigest string `json:"policy_digest"`
	StatusText   string `json:"status_text"`
}

// BootstrapForExecution avoids network discovery for a freshly verified leased
// policy. Discovery/enrollment commands retain BootstrapControlPlane semantics.
func BootstrapForExecution(serverURL string) (BootstrapResult, error) {
	s := policystore.New("")
	if path, st, ok := s.FreshExecutionPolicy(serverURL); ok {
		return BootstrapResult{Cached: true, ActiveURL: serverURL, PolicyPath: path, PolicyDigest: st.Digest,
			StatusText: "CACHED: verified signed policy within the existing freshness and lease budgets"}, nil
	}
	return BootstrapControlPlane(serverURL)
}

// probeEndpoint tests whether a given control plane URL is alive and responding.
func probeEndpoint(url string, timeout time.Duration, skipTLS bool) bool {
	if url == "" {
		return false
	}
	url = strings.TrimRight(url, "/")

	client := httptransport.New(timeout)
	if httptransport.MockTransport == nil && skipTLS {
		client.Transport = httptransport.Hybrid(&http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		})
	}

	healthURL := url + "/health"
	resp, err := client.Get(healthURL)
	if err != nil {
		return false
	}
	if resp != nil {
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	return false
}

// BootstrapControlPlane executes the full cascading discovery and policy synchronization.
//
// Order of Resolution:
//  1. Explicitly configured URL (via flag, env vars BAP_SERVER_URL/BAP_CONTROL_PLANE_URL, or local/global config files).
//  2. If unconfigured (first-time start):
//     a. "https://bap-controlplane.onrender.com" with a 30-second cold-start budget:
//     - Try 1 (up to 12s timeout)
//     - If failed, wait 15 seconds to allow the sleeping Render instance to spin up
//     - Try 2 (up to 15s timeout)
//     b. If onrender fails after 30s, probe local HTTPS: "https://localhost:8443" and "https://127.0.0.1:8443".
//     c. If 8443 fails, probe local HTTP: "http://localhost:8080" and "http://127.0.0.1:8080".
//  3. Once connected, sync policy.cedar from the control plane and store in the policy cache.
//  4. Fail-closed invariant:
//     - If ALL control planes are unreachable:
//     - If a valid policy.cedar is available locally on disk: enter Degraded Mode.
//     - If NO policy.cedar is available: FAIL CLOSED! bapedge cannot start.
func BootstrapControlPlane(serverOverride string) (BootstrapResult, error) {
	endpoints := ResolveEndpoints()
	serverURL := strings.TrimSpace(serverOverride)

	isExplicit := serverURL != ""
	if !isExplicit {
		if envURL := getFirstEnv("BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "LTD_SERVER_URL"); envURL != "" {
			serverURL = envURL
			isExplicit = true
		} else if endpoints.ConfigSource != "default_fallback" && endpoints.ControlPlaneURL != "" {
			serverURL = endpoints.ControlPlaneURL
			isExplicit = true
		}
	}

	policyStore := policystore.New("")
	var activeURL string
	connected := false

	// Check if local policy already exists on disk (enables immediate degraded mode if offline)
	hasLocalPolicy := false
	// An idle machine's offline window runs out; renew it before anything reads the cache.
	if cedarPath, _, _, err := policyStore.CurrentOrRenew("", 5*time.Second); err == nil && cedarPath != "" {
		hasLocalPolicy = true
	}

	isCI := os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("BAP_TEST_MODE") == "1" || os.Getenv("BAP_FAST_BOOT") == "1"

	sleepDuration := 15 * time.Second
	probeTimeout := 12 * time.Second
	retryTimeout := 15 * time.Second

	if isCI {
		sleepDuration = 50 * time.Millisecond
		probeTimeout = 1 * time.Second
		retryTimeout = 1 * time.Second
	} else if hasLocalPolicy {
		// When local policy is cached, operate fast: don't freeze user interaction on offline remote
		sleepDuration = 100 * time.Millisecond
		probeTimeout = 2 * time.Second
		retryTimeout = 2 * time.Second
	}

	if isExplicit && hasLocalPolicy {
		// A verified sync is the authoritative connectivity check. A separate
		// public health probe adds a network round trip without adding trust.
		activeURL = strings.TrimRight(serverURL, "/")
		connected = true
	} else if isExplicit {
		serverURL = strings.TrimRight(serverURL, "/")
		isLocal := strings.Contains(serverURL, "localhost") || strings.Contains(serverURL, "127.0.0.1") || strings.Contains(serverURL, "::1")
		isRemote := !isLocal

		if isRemote {
			// Remote explicit endpoint: allow 2 attempts with cold-start sleep for cloud wake-up
			if probeEndpoint(serverURL, probeTimeout, false) {
				activeURL = serverURL
				connected = true
			} else {
				time.Sleep(sleepDuration)
				if probeEndpoint(serverURL, retryTimeout, false) {
					activeURL = serverURL
					connected = true
				}
			}
		} else {
			// Local explicit endpoint
			localTimeout := 3 * time.Second
			if isCI {
				localTimeout = 1 * time.Second
			}
			if probeEndpoint(serverURL, localTimeout, true) {
				activeURL = serverURL
				connected = true
			}
		}
	} else {
		// First-time start: run the full discovery cascade
		// Step 1: Primary cloud target (https://bap-controlplane.onrender.com) with 30s budget
		cloudURL := DefaultCloudControlPlaneURL
		if probeEndpoint(cloudURL, probeTimeout, false) {
			activeURL = cloudURL
			connected = true
		} else {
			// Render cold-start wait
			time.Sleep(sleepDuration)
			if probeEndpoint(cloudURL, retryTimeout, false) {
				activeURL = cloudURL
				connected = true
			}
		}

		// Step 2: Fallback to local HTTPS (8443)
		if !connected {
			for _, localHTTPS := range []string{DefaultLocalHTTPSURL, "https://127.0.0.1:8443"} {
				if probeEndpoint(localHTTPS, 2*time.Second, true) {
					activeURL = localHTTPS
					connected = true
					break
				}
			}
		}

		// Step 3: Fallback to local HTTP (8080)
		if !connected {
			for _, localHTTP := range []string{DefaultLocalHTTPURL, "http://127.0.0.1:8080"} {
				if probeEndpoint(localHTTP, 2*time.Second, false) {
					activeURL = localHTTP
					connected = true
					break
				}
			}
		}
	}

	// With usable rules on disk, a slow control plane must not hold the command for long. Two
	// seconds is what the background sync loop already allows.
	syncTimeout := 5 * time.Second
	if hasLocalPolicy {
		syncTimeout = 2 * time.Second
	}

	// If connected, sync policy.cedar from the active control plane
	if connected && activeURL != "" {
		bundle, isFallback, syncErr := policyStore.SyncWithServer(activeURL, "", syncTimeout)
		if syncErr == nil && !isFallback {
			cedarPath := filepath.Join(policyStore.Directory(), "policy.cedar")
			if fi, err := os.Stat(cedarPath); err != nil || fi.Size() == 0 {
				if curPath, _, _, err := policyStore.Current(); err == nil && curPath != "" {
					cedarPath = curPath
				}
			}
			return BootstrapResult{
				ActiveURL:    activeURL,
				Connected:    true,
				DegradedMode: false,
				PolicyPath:   cedarPath,
				PolicyDigest: bundle.Digest,
				StatusText:   fmt.Sprintf("ONLINE: Connected to %s (Policy synced, digest: %s)", activeURL, bundle.Digest),
			}, nil
		}
	}

	// Control plane is offline / unreachable: check for local policy.cedar
	cedarPath, _, stateRec, err := policyStore.Current()
	if err != nil || cedarPath == "" {
		if errors.Is(err, policystore.ErrPolicyExpired) {
			return BootstrapResult{}, policystore.ErrPolicyExpired
		}
		integrityFailure := errors.Is(err, policystore.ErrPolicyTampered) || errors.Is(err, policystore.ErrDigestMismatch)
		if integrityFailure && DevOverrideActive != nil && DevOverrideActive() {
			// Developer override: a human is repairing BAP itself. Integrity failures must not lock
			// them out, so run on the unverified local policy, loudly flagged as degraded.
			// Nothing is accepted or re-cached; credentials/revocation/Cedar rules still apply.
			if p := policyStore.UnverifiedPolicyPath(); p != "" {
				fallbackURL := activeURL
				if fallbackURL == "" {
					fallbackURL = serverURL
				}
				return BootstrapResult{
					ActiveURL:    fallbackURL,
					Connected:    false,
					DegradedMode: true,
					PolicyPath:   p,
					StatusText:   fmt.Sprintf("DEV OVERRIDE: policy integrity check bypassed (%v). Running on UNVERIFIED local policy %s until the control plane re-issues signed rules.", err, p),
				}, nil
			}
		}
		if errors.Is(err, policystore.ErrPolicyTampered) {
			// FAIL-CLOSED: the cached signed rules were altered/removed and the control plane
			// cannot re-issue them right now. Refuse to run on them.
			return BootstrapResult{}, fmt.Errorf("%w (control plane unreachable; bapedge will not run until it reconnects and re-issues signed rules)", policystore.ErrPolicyTampered)
		}
		// FAIL-CLOSED: No control plane and no local policy file exists.
		return BootstrapResult{}, ErrNoPolicyAvailable
	}

	fallbackURL := activeURL
	if fallbackURL == "" {
		if serverURL != "" {
			fallbackURL = serverURL
		} else {
			fallbackURL = DefaultCloudControlPlaneURL
		}
	}

	return BootstrapResult{
		ActiveURL:    fallbackURL,
		Connected:    false,
		DegradedMode: true,
		PolicyPath:   cedarPath,
		PolicyDigest: stateRec.Digest,
		StatusText:   fmt.Sprintf("DEGRADED MODE: Control plane offline (%s). Operating with local cached policy %s.", fallbackURL, cedarPath),
	}, nil
}
