package config

import (
	"bap-edge/internal/state"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// OIDCConfig defines client-side and discovered Enterprise IdP parameters.
type OIDCConfig struct {
	Enabled         bool     `json:"enabled"`
	Provider        string   `json:"provider,omitempty"`
	IssuerURL       string   `json:"issuer_url,omitempty"`
	ClientID        string   `json:"client_id,omitempty"`
	VerificationURI string   `json:"verification_uri,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	TenantID        string   `json:"tenant_id,omitempty"`
	AllowedDomains  []string `json:"allowed_domains,omitempty"`
}

// EndpointsConfig holds central host and endpoint URLs for BAP services.
type EndpointsConfig struct {
	ControlPlaneURL string `json:"controlplane_url"`
	GatewayURL      string `json:"gateway_url"`
	EnvoyURL        string `json:"envoy_url"`
	TrustDomain     string `json:"trust_domain"`
	Environment     string `json:"environment,omitempty"`
	EnforcementMode string `json:"enforcement_mode,omitempty"`
	// Approval is how a command needing approval is handled: "ask", or anything else for handoff.
	Approval string `json:"approval,omitempty"`
	// IgnoredModeSources are repository files that asked for a mode other than enforce and were ignored.
	IgnoredModeSources []string `json:"-"`
	// RefusedMode is a non-enforce mode that was asked for locally and refused because the control
	// plane has not switched audit mode on for this machine; RefusedModeWhy says why.
	RefusedMode    string `json:"-"`
	RefusedModeWhy string `json:"-"`
	ConfigSource   string `json:"-"`
	// ModeSource is where EnforcementMode came from; ConfigSource follows the endpoints instead.
	ModeSource string     `json:"-"`
	OIDC       OIDCConfig `json:"oidc,omitempty"`

	// LockEndpoints, set in the managed (system-wide) config, makes that file
	// authoritative: env vars, project and user files cannot override it, and
	// there is no localhost fallback.
	LockEndpoints bool `json:"lock_endpoints,omitempty"`
	// Locked and Override are computed, never read from disk.
	Locked   bool   `json:"-"`
	Override string `json:"-"` // non-empty while a break-glass override is active
}

const (
	DefaultControlPlaneURL = "https://bap-controlplane.onrender.com"
	DefaultGatewayURL      = "http://localhost:9090"
	DefaultEnvoyURL        = "http://localhost:10000"
	DefaultTrustDomain     = "bap.internal"
)

// ResolveEndpoints returns the active configuration. If the system-wide managed
// config is locked (lock_endpoints, or environment "production"), it is the only
// source and an unexpired break-glass file may override the control plane URL.
// Otherwise it checks:
// 1. Environment variables (BAP_SERVER_URL, BAP_CONTROL_PLANE_URL, BAP_GATEWAY_URL, etc.)
// 2. Local repository / directory bap-config.json (walking up to 4 levels)
// 3. User home directory (~/.bap/config.json or ~/.ltd/credentials.json)
// 4. System-wide corporate path (%PROGRAMDATA%\BAP\config.json or /etc/bap/config.json)
// 5. Default local fallback (localhost:8080 / localhost:9090)
func ResolveEndpoints() EndpointsConfig {
	// 0. A locked managed config is authoritative and short-circuits everything below.
	if m, path := loadManaged(); isLocked(m) {
		return resolveLocked(m, path)
	}

	cfg := EndpointsConfig{
		ControlPlaneURL: DefaultControlPlaneURL,
		GatewayURL:      DefaultGatewayURL,
		EnvoyURL:        DefaultEnvoyURL,
		TrustDomain:     DefaultTrustDomain,
		Environment:     "development",
		EnforcementMode: "enforce",
		ConfigSource:    "default_fallback",
		ModeSource:      "default",
	}

	// 1. Try configuration files in priority order
	configFiles := getCandidateConfigFilePaths()
	for _, path := range configFiles {
		if fileCfg, err := loadConfigFile(path); err == nil {
			if fileCfg.ControlPlaneURL != "" {
				cfg.ControlPlaneURL = strings.TrimRight(fileCfg.ControlPlaneURL, "/")
			}
			if fileCfg.GatewayURL != "" {
				cfg.GatewayURL = strings.TrimRight(fileCfg.GatewayURL, "/")
			}
			if fileCfg.EnvoyURL != "" {
				cfg.EnvoyURL = strings.TrimRight(fileCfg.EnvoyURL, "/")
			}
			if fileCfg.TrustDomain != "" {
				cfg.TrustDomain = fileCfg.TrustDomain
			}
			if fileCfg.Environment != "" {
				cfg.Environment = fileCfg.Environment
			}
			cfg.ConfigSource = path
			break
		}
	}

	// The enforcement mode comes from workstation-level configuration only (see applyTrustedMode).
	applyTrustedMode(&cfg)

	// 2. Check credentials.json if control plane URL is still default
	if cfg.ControlPlaneURL == DefaultControlPlaneURL {
		if credsURL := loadServerURLFromCredentials(); credsURL != "" {
			// Do not let a stale local loopback URL (e.g. localhost:8443) override cloud fleet default
			if !strings.Contains(credsURL, "localhost") && !strings.Contains(credsURL, "127.0.0.1") {
				cfg.ControlPlaneURL = credsURL
				cfg.ConfigSource = "user_credentials"
			}
		}
	}

	// 3. Environment variable overrides (Highest Precedence)
	if envCP := getFirstEnv("BAP_SERVER_URL", "BAP_CONTROL_PLANE_URL", "LTD_SERVER_URL"); envCP != "" {
		cfg.ControlPlaneURL = strings.TrimRight(envCP, "/")
		cfg.ConfigSource = "environment_variable"
	}
	if envGW := getFirstEnv("BAP_GATEWAY_URL", "LTD_GATEWAY_URL"); envGW != "" {
		cfg.GatewayURL = strings.TrimRight(envGW, "/")
	}
	if envEnvoy := getFirstEnv("BAP_ENVOY_URL"); envEnvoy != "" {
		cfg.EnvoyURL = strings.TrimRight(envEnvoy, "/")
	}
	if envTD := getFirstEnv("BAP_TRUST_DOMAIN"); envTD != "" {
		cfg.TrustDomain = envTD
	}
	if envEnv := getFirstEnv("BAP_ENV"); envEnv != "" {
		cfg.Environment = envEnv
	}
	if envMode := getFirstEnv("BAP_ENFORCEMENT_MODE", "BAP_MODE"); envMode != "" {
		cfg.EnforcementMode = strings.ToLower(strings.TrimSpace(envMode))
		cfg.ModeSource = "environment variable BAP_ENFORCEMENT_MODE"
		if getFirstEnv("BAP_ENFORCEMENT_MODE") == "" {
			cfg.ModeSource = "environment variable BAP_MODE"
		}
	}
	if envOIDCProvider := getFirstEnv("BAP_OIDC_PROVIDER"); envOIDCProvider != "" {
		cfg.OIDC.Provider = envOIDCProvider
		cfg.OIDC.Enabled = true
	}
	if envOIDCClient := getFirstEnv("BAP_OIDC_CLIENT_ID"); envOIDCClient != "" {
		cfg.OIDC.ClientID = envOIDCClient
		cfg.OIDC.Enabled = true
	}
	if envOIDCTenant := getFirstEnv("BAP_OIDC_TENANT_ID"); envOIDCTenant != "" {
		cfg.OIDC.TenantID = envOIDCTenant
	}
	if envOIDCIssuer := getFirstEnv("BAP_OIDC_ISSUER_URL"); envOIDCIssuer != "" {
		cfg.OIDC.IssuerURL = envOIDCIssuer
	}
	if cfg.EnforcementMode == "" {
		cfg.EnforcementMode = "enforce"
	}
	refuseUnauthorisedLooseMode(&cfg)
	// Login enrollment is the workstation-wide reporting authority. A stale
	// repository file or shell environment must not redirect an enrolled device.
	if enrolled := EnrolledControlPlaneURL(); enrolled != "" {
		cfg.ControlPlaneURL = enrolled
		cfg.ConfigSource = "workstation_enrollment"
	}
	cfg.GatewayURL = PermittedGatewayURL(cfg.GatewayURL)

	return cfg
}

// Handoff says whether a person runs what would otherwise need approval. It is the default.
func (c EndpointsConfig) Handoff() bool { return c.Approval != "ask" }

// DangerGate says whether a danger-zone option (see policystore) is switched on for this machine
// by its control plane, and why not when it is not. cmd registers it; with nothing registered
// nothing is switched on, so a program that forgets to register it fails closed.
var DangerGate func(id string) (bool, string)

// DangerAuditMode is the danger-zone option that lets the enforcement mode be anything but "enforce".
const DangerAuditMode = "audit-mode"

// refuseUnauthorisedLooseMode keeps a machine in enforce mode when something local (an environment
// variable, a file in the profile) asks for audit and the control plane has not switched audit
// mode on for it. The locked managed configuration never reaches here: an administrator's own
// choice is not a local override.
func refuseUnauthorisedLooseMode(cfg *EndpointsConfig) {
	if cfg.EnforcementMode == "enforce" {
		return
	}
	ok, why := false, "no danger-zone gate is registered"
	if DangerGate != nil {
		ok, why = DangerGate(DangerAuditMode)
	}
	if ok {
		return
	}
	if cfg.ModeSource != "" {
		cfg.IgnoredModeSources = append(cfg.IgnoredModeSources, cfg.ModeSource)
	}
	cfg.RefusedMode = cfg.EnforcementMode
	cfg.RefusedModeWhy = why
	cfg.EnforcementMode = "enforce"
	cfg.ModeSource = "default (audit mode was asked for but is a danger-zone option: " + why + ")"
}

// EnrolledControlPlaneURL returns only enrollment metadata, never the proof.
func EnrolledControlPlaneURL() string {
	data, err := os.ReadFile(state.CredentialsPath())
	if err != nil {
		return ""
	}
	var creds struct {
		ServerURL    string `json:"server_url"`
		SessionToken string `json:"session_token"`
		InstanceID   string `json:"instance_id"`
	}
	if json.Unmarshal(data, &creds) != nil || creds.SessionToken == "" || creds.InstanceID == "" {
		return ""
	}
	return strings.TrimRight(creds.ServerURL, "/")
}

// ReportingEndpoint preserves isolated pre-enrollment development overrides;
// enrolled or managed workstations always use their master destination.
func ReportingEndpoint(requested string) string {
	cfg := ResolveEndpoints()
	if cfg.Locked || cfg.ConfigSource == "workstation_enrollment" {
		return cfg.ControlPlaneURL
	}
	return requested
}

func CheckReportingEnrollment(destination string) error {
	if enrolled := EnrolledControlPlaneURL(); enrolled != "" && strings.TrimRight(destination, "/") != enrolled {
		return fmt.Errorf("reporting destination conflicts with workstation enrollment; re-authenticate against the managed control plane")
	}
	return nil
}

func getFirstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func getCandidateConfigFilePaths() []string {
	return append(localConfigFilePaths(), trustedConfigFilePaths()...)
}

// localConfigFilePaths are the files found by walking up from the working directory. They belong to a
// repository or a worktree: different checkouts hold different copies, and an agent working in one can
// write it. They set endpoints, but never the enforcement mode.
func localConfigFilePaths() []string {
	var candidates []string

	// Current working directory and parent search (up to 4 levels)
	cwd, err := os.Getwd()
	if err == nil {
		curr := cwd
		for i := 0; i < 4; i++ {
			candidates = append(candidates, filepath.Join(curr, ".bap", "bap-config.json"))
			candidates = append(candidates, filepath.Join(curr, ".bap", "config.json"))
			candidates = append(candidates, filepath.Join(curr, "bap-config.json"))
			parent := filepath.Dir(curr)
			if parent == curr {
				break
			}
			curr = parent
		}
	}
	return candidates
}

// trustedConfigFilePaths are the workstation-level files: the installation's state directory, the
// directory the binary runs from, the user's profile and the system-wide path. The mode comes from these.
func trustedConfigFilePaths() []string {
	var candidates []string

	// Authoritative .bapstate config path
	candidates = append(candidates, state.ConfigPath())

	// Executable directory
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(exeDir, "bap-config.json"))
		candidates = append(candidates, filepath.Join(exeDir, "..", "bap-config.json"))
	}

	// User home directory: ~/bin/bap-config.json, ~/.bap/config.json, ~/.bap/bap-config.json, and ~/.ltd/config.json
	if home, err := os.UserHomeDir(); err == nil && state.PortableRoot() == "" {
		candidates = append(candidates, filepath.Join(home, "bin", "bap-config.json"))
		candidates = append(candidates, filepath.Join(home, ".bap", "config.json"))
		candidates = append(candidates, filepath.Join(home, ".bap", "bap-config.json"))
		candidates = append(candidates, filepath.Join(home, ".ltd", "config.json"))
	}

	// System-wide corporate path
	if runtime.GOOS == "windows" {
		if progData := os.Getenv("ProgramData"); progData != "" {
			candidates = append(candidates, filepath.Join(progData, "BAP", "config.json"))
			candidates = append(candidates, filepath.Join(progData, "BAP", "bap-config.json"))
		}
	} else {
		candidates = append(candidates, "/etc/bap/config.json")
		candidates = append(candidates, "/etc/bap/bap-config.json")
	}

	return candidates
}

func loadConfigFile(path string) (*EndpointsConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg EndpointsConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err == nil {
		if cfg.ControlPlaneURL == "" || cfg.ControlPlaneURL == DefaultControlPlaneURL {
			for _, k := range []string{"control_plane_url", "server_url", "server", "controlplane", "controlPlaneUrl"} {
				if v, ok := raw[k].(string); ok && v != "" {
					cfg.ControlPlaneURL = strings.TrimRight(v, "/")
					break
				}
			}
		}
		if cfg.GatewayURL == "" || cfg.GatewayURL == DefaultGatewayURL {
			for _, k := range []string{"gateway_url", "pep_url", "gatewayUrl", "gateway"} {
				if v, ok := raw[k].(string); ok && v != "" {
					cfg.GatewayURL = strings.TrimRight(v, "/")
					break
				}
			}
		}
	}
	return &cfg, nil
}

func loadServerURLFromCredentials() string {
	credsPath := state.CredentialsPath()
	data, err := os.ReadFile(credsPath)
	if err != nil {
		return ""
	}
	var creds struct {
		ServerURL string `json:"server_url"`
	}
	if err := json.Unmarshal(data, &creds); err == nil && creds.ServerURL != "" {
		return strings.TrimRight(creds.ServerURL, "/")
	}
	return ""
}

// SaveConfig writes the configuration to the specified path or defaults to .bapstate/config.json.
func SaveConfig(cfg EndpointsConfig, targetPath string) error {
	if targetPath == "" {
		targetPath = state.ConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil && filepath.Dir(targetPath) != "." {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(targetPath, data, 0644)
}

// applyTrustedMode sets the enforcement mode from the first workstation-level file that names one.
// A repository file is never consulted: the mode must be the same in every checkout and worktree of a
// machine, and a file an agent can write must not be able to switch enforcement off. Files that asked
// for a mode other than enforce are listed in IgnoredModeSources so status can say so. An unreadable or
// invalid file names no mode, so the result falls back to enforce.
func applyTrustedMode(cfg *EndpointsConfig) {
	trusted := trustedConfigFilePaths()
	for _, path := range trusted {
		f, err := loadConfigFile(path)
		if err != nil || strings.TrimSpace(f.EnforcementMode) == "" {
			continue
		}
		cfg.EnforcementMode = strings.ToLower(strings.TrimSpace(f.EnforcementMode))
		cfg.ModeSource = path
		break
	}
	// How approval is handled comes from the same files, never from a repository or the environment.
	named := os.Getenv("BAP_CONFIG")
	for _, path := range append([]string{filepath.Join(state.Dir(), "config.json")}, trusted...) {
		if named != "" && path == named {
			continue
		}
		if f, err := loadConfigFile(path); err == nil && strings.TrimSpace(f.Approval) != "" {
			cfg.Approval = strings.ToLower(strings.TrimSpace(f.Approval))
			break
		}
	}
	isTrusted := map[string]bool{}
	for _, path := range trusted {
		isTrusted[filepath.Clean(path)] = true
	}
	for _, path := range localConfigFilePaths() {
		if isTrusted[filepath.Clean(path)] {
			continue
		}
		if f, err := loadConfigFile(path); err == nil {
			if m := strings.ToLower(strings.TrimSpace(f.EnforcementMode)); m != "" && m != "enforce" {
				cfg.IgnoredModeSources = append(cfg.IgnoredModeSources, path)
			}
		}
	}
}
