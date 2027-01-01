package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"bap-edge/internal/attest"
	"bap-edge/internal/config"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/policystore"
	"bap-edge/internal/proofkey"
	"bap-edge/internal/state"
)

type oidcDiscoveryConfig struct {
	Enabled         bool     `json:"enabled"`
	Provider        string   `json:"provider"`
	IssuerURL       string   `json:"issuer_url"`
	ClientID        string   `json:"client_id"`
	VerificationURI string   `json:"verification_uri"`
	Scopes          []string `json:"scopes"`
	TenantID        string   `json:"tenant_id"`
	AllowedDomains  []string `json:"allowed_domains"`
}

type oidcDeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type oidcDeviceTokenResponse struct {
	Status       string   `json:"status"`
	Error        string   `json:"error,omitempty"`
	UserEmail    string   `json:"user_email"`
	Department   string   `json:"department"`
	Groups       []string `json:"groups"`
	AgentID      string   `json:"agent_id"`
	AppID        string   `json:"app_id"`
	InstanceID   string   `json:"instance_id"`
	SessionToken string   `json:"session_token"`
	Provider     string   `json:"provider"`

	// Signed-policy trust anchor delivered by the authenticated enrollment.
	PolicyAssetID   string `json:"policy_asset_id,omitempty"`
	PolicyKeyID     string `json:"policy_key_id,omitempty"`
	PolicyPublicKey string `json:"policy_public_key,omitempty"`
}

// RunLogin executes the RFC 8628 OAuth 2.0 / OIDC Device Authorization Flow
// to bind the edge agent session to the engineer's corporate identity (Okta / Entra ID).
func RunLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	epCfg := config.ResolveEndpoints()
	serverURL := fs.String("server", epCfg.ControlPlaneURL, "bap-controlplane URL")
	providerFlag := fs.String("provider", "", "Enterprise OIDC provider ('entra', 'okta', or 'generic')")
	userEmailFlag := fs.String("email", "", "Corporate user email (for testing or interactive simulation)")
	deptFlag := fs.String("department", "Engineering", "Corporate department claim (e.g. Finance, Engineering)")
	groupsFlag := fs.String("groups", "developers,ai-assist-users", "Comma-separated group memberships")
	verifyNow := fs.Bool("verify-now", false, "Approve this sign-in with the administrator token instead of a browser (automation/CI)")
	adminTokenFile := fs.String("admin-token-file", "", "File holding the administrator token for --verify-now (default: $BAP_ADMIN_TOKEN)")
	configPath := fs.String("config", DefaultCredentialsPath(), "Path to store enrolled credentials")
	caCertPath := fs.String("ca-cert", os.Getenv("BAP_CA_CERT"), "Path to custom CA certificate for HTTPS verification")
	insecureTLS := fs.Bool("insecure", false, "Skip TLS certificate verification (development only)")
	deviceTypeFlag := fs.String("type", "", "Workstation device type ('laptop', 'desktop', or 'server')")
	forceFlag := fs.Bool("force", false, "Force re-authentication even if already registered")
	noDaemonFlag := fs.Bool("no-daemon", false, "Do not auto-start background supervisor daemon after login")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireInsecureTLSGrant(*insecureTLS, *serverURL); err != nil {
		return err
	}

	// Checked first, so that a missing token costs nothing: neither stored credentials nor a
	// pending sign-in.
	var adminToken string
	if *verifyNow {
		var err error
		if adminToken, err = readAdminToken("--verify-now", *adminTokenFile); err != nil {
			return err
		}
		if err := checkAdminEndpoint(*serverURL, *insecureTLS); err != nil {
			return err
		}
	}

	// 1. Prevent duplicate agent registration if workstation is already authenticated
	credsFile := *configPath
	if credsFile == "" {
		credsFile = DefaultCredentialsPath()
	}

	if !*forceFlag {
		cData, cErr := os.ReadFile(credsFile)
		if cErr != nil && (*configPath == "" || *configPath == DefaultCredentialsPath()) {
			altPath := state.CredentialsPath()
			if altPath != credsFile {
				if aData, aErr := os.ReadFile(altPath); aErr == nil {
					cData = aData
					cErr = nil
					credsFile = altPath
				}
			}
		}

		if cErr == nil && len(cData) > 0 {
			var existing StoredCredentials
			if json.Unmarshal(cData, &existing) == nil && existing.AgentID != "" && existing.SessionToken != "" {
				// Verify if existing enrollment has expired, been revoked, or been deregistered on the control plane
				isDeregistered := false

				// 1. Check local JWT expiration
				if isTokenExpired(existing.SessionToken) {
					isDeregistered = true
				}

				checkURL := *serverURL
				if checkURL == "" {
					checkURL = existing.ServerURL
				}

				// 2. Query central revocations and active session health
				if !isDeregistered && checkURL != "" {
					probeClient := httptransport.New(5 * time.Second)
					if *insecureTLS {
						probeClient.Transport = httptransport.Hybrid(&http.Transport{
							TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
						})
					}

					// Check central revocations
					if rResp, rErr := probeClient.Get(strings.TrimRight(checkURL, "/") + "/api/v1/control/revocations"); rErr == nil {
						if rResp.StatusCode == http.StatusOK {
							var rData struct {
								DeregisteredAgents []string `json:"deregistered_agents"`
								RevokedSessions    []string `json:"revoked_sessions"`
								RevokedAgents      []string `json:"revoked_agents"`
								QuarantinedAgents  []string `json:"quarantined_agents"`
							}
							if json.NewDecoder(rResp.Body).Decode(&rData) == nil {
								allRevoked := append(append(append(rData.DeregisteredAgents, rData.RevokedSessions...), rData.RevokedAgents...), rData.QuarantinedAgents...)
								for _, d := range allRevoked {
									if d == existing.AgentID || d == existing.InstanceID || d == existing.SessionToken {
										isDeregistered = true
										break
									}
								}
							}
						}
						_ = rResp.Body.Close()
					}

					// Verify active session with heartbeat probe
					if !isDeregistered {
						hbPayload := map[string]string{
							"agent_id":   existing.AgentID,
							"session_id": existing.AgentID,
						}
						hbBytes, _ := json.Marshal(hbPayload)
						if hbReq, hbErr := http.NewRequest(http.MethodPost, strings.TrimRight(checkURL, "/")+"/api/v1/sessions/heartbeat", bytes.NewReader(hbBytes)); hbErr == nil {
							hbReq.Header.Set("Content-Type", "application/json")
							if existing.SessionToken != "" {
								hbReq.Header.Set("Authorization", "Bearer "+existing.SessionToken)
							}
							if hbResp, postErr := probeClient.Do(hbReq); postErr == nil {
								if hbResp.StatusCode == http.StatusOK {
									var hbData struct {
										Status string `json:"status"`
										Action string `json:"action"`
									}
									if json.NewDecoder(hbResp.Body).Decode(&hbData) == nil {
										if hbData.Status == "revoked" || hbData.Status == "closed" || hbData.Status == "deregistered" || hbData.Action == "terminate" {
											isDeregistered = true
										}
									}
								}
								_ = hbResp.Body.Close()
							}
						}
					}
				}

				if !isDeregistered {
					fmt.Println()
					fmt.Println("================================================================================")
					fmt.Println("  ❌ ERROR: This workstation is already registered and authenticated.")
					fmt.Println("================================================================================")
					if existing.UserEmail != "" {
						fmt.Printf("   User Email:    %s (%s)\n", existing.UserEmail, existing.IdPProvider)
					}
					fmt.Printf("   Agent ID:      %s\n", existing.AgentID)
					if existing.InstanceID != "" {
						fmt.Printf("   Workstation:   %s\n", existing.InstanceID)
					}
					if existing.ServerURL != "" {
						fmt.Printf("   Control Plane: %s\n", existing.ServerURL)
					}
					fmt.Println("--------------------------------------------------------------------------------")
					fmt.Println("   You must run 'bap logout' before you can log in again.")
					fmt.Println("   Alternatively, run 'bap status' to inspect current session health,")
					fmt.Println("   or run 'bap login --force' to force re-authentication.")
					fmt.Println("================================================================================")
					return fmt.Errorf("workstation is already authenticated as %s (Agent ID: %s); run 'bap logout' before logging in again", existing.UserEmail, existing.AgentID)
				} else {
					// Stale credentials from an expired, revoked, or remotely deregistered session; cleanly purge all
					state.PurgeAllCredentials(credsFile)
				}
			}
		}
	}

	// 1. Build HTTP client
	httpClient := httptransport.New(10 * time.Second)
	if *insecureTLS {
		httpClient = &http.Client{
			Transport: httptransport.Hybrid(&http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			}),
			Timeout: 10 * time.Second,
		}
	} else if *caCertPath != "" {
		if caData, err := os.ReadFile(*caCertPath); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caData) {
				httpClient = &http.Client{
					Transport: httptransport.Hybrid(&http.Transport{
						TLSClientConfig: &tls.Config{RootCAs: pool},
					}),
					Timeout: 10 * time.Second,
				}
			}
		}
	}

	// 2. Discover server OIDC configuration
	provider := *providerFlag
	if provider == "" {
		if epCfg.OIDC.Provider != "" {
			provider = epCfg.OIDC.Provider
		} else {
			// Query control plane /api/v1/auth/oidc/config
			cfgURL := fmt.Sprintf("%s/api/v1/auth/oidc/config", *serverURL)
			if resp, err := httpClient.Get(cfgURL); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var disc oidcDiscoveryConfig
					if json.NewDecoder(resp.Body).Decode(&disc) == nil && disc.Provider != "" {
						provider = disc.Provider
					}
				}
			}
		}
	}
	if provider == "" {
		provider = "entra"
	}

	// 3. Compute binary hash for attestation
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}
	binHash, err := attest.ComputeFileSHA256(exePath)
	if err != nil {
		return fmt.Errorf("failed to compute binary hash for %q: %w", exePath, err)
	}
	hostname, _ := os.Hostname()
	devType := strings.ToLower(strings.TrimSpace(*deviceTypeFlag))
	if devType == "" {
		devType = detectDeviceType()
	}
	outboundIP := getOutboundIP()

	// 4. Initiate Device Authorization Flow (RFC 8628)
	deviceCodeURL := fmt.Sprintf("%s/api/v1/auth/oidc/device-code", *serverURL)
	// The proof key grants are bound to (ADR-012); kept across re-login.
	proofKey, err := proofkey.LoadOrCreate()
	if err != nil {
		return fmt.Errorf("proof key: %w", err)
	}
	codeReqBody, _ := json.Marshal(map[string]interface{}{
		"public_key":  proofkey.PublicKeyB64(proofKey),
		"client_id":   "bap-edge-cli",
		"scope":       "openid profile email groups",
		"provider":    provider,
		"hostname":    hostname,
		"binary_hash": binHash,
		"app_id":      "workstation-" + devType,
		"device_type": devType,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"ip_address":  outboundIP,
	})

	resp, err := httpClient.Post(deviceCodeURL, "application/json", bytes.NewReader(codeReqBody))
	if err != nil {
		return fmt.Errorf("failed to connect to control plane at %s: %w", deviceCodeURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("control plane device authorization initiation failed (%d): %s", resp.StatusCode, string(bodyBytes))
	}

	var codeResp oidcDeviceCodeResponse
	if err := json.NewDecoder(resp.Body).Decode(&codeResp); err != nil {
		return fmt.Errorf("failed to parse device code response: %w", err)
	}

	idpLabel := "Microsoft Entra ID"
	if strings.EqualFold(provider, "okta") {
		idpLabel = "Okta Workforce Identity Cloud"
	} else if strings.EqualFold(provider, "google") {
		idpLabel = "Google Identity (Free Community / Beta)"
	} else if strings.EqualFold(provider, "github") {
		idpLabel = "GitHub Developer Identity"
	} else if strings.EqualFold(provider, "generic") {
		idpLabel = "Corporate OpenID Connect (OIDC)"
	}

	fmt.Println()
	fmt.Println("===========================================================================")
	fmt.Printf("   BAP Identity Provider Federation (RFC 8628 Device Flow)\n")
	fmt.Println("===========================================================================")
	if *providerFlag == "" {
		fmt.Println(" Identity Provider: Community SSO (Google or GitHub) / Enterprise (Entra / Okta)")
	} else {
		fmt.Printf(" Identity Provider: %s\n", idpLabel)
	}
	fmt.Println(" To authenticate your local agent session:")
	fmt.Printf("   1. Open your browser and navigate to:\n")
	fmt.Printf("      %s\n", codeResp.VerificationURI)
	fmt.Printf("   2. Enter the user code:\n")
	fmt.Printf("      %s\n", codeResp.UserCode)
	if codeResp.VerificationURIComplete != "" {
		fmt.Printf("   (Direct Link: %s)\n", codeResp.VerificationURIComplete)
	}
	fmt.Println("===========================================================================")
	fmt.Println("[*] Waiting for browser authorization...")

	// 5. If --verify-now is specified (e.g. CI/scripting/testing), trigger instant verification
	if *verifyNow {
		verifyURL := fmt.Sprintf("%s/api/v1/auth/oidc/device-verify", *serverURL)
		email := *userEmailFlag
		if email == "" {
			email = "developer@corp.internal"
		}
		var groupsList []string
		for _, g := range strings.Split(*groupsFlag, ",") {
			if trimmed := strings.TrimSpace(g); trimmed != "" {
				groupsList = append(groupsList, trimmed)
			}
		}
		verifyBody, _ := json.Marshal(map[string]interface{}{
			"user_code":  codeResp.UserCode,
			"user_email": email,
			"department": *deptFlag,
			"groups":     groupsList,
			"provider":   provider,
		})
		vResp, vErr := postAsAdmin(httpClient, verifyURL, adminToken, verifyBody, *insecureTLS)
		if vErr != nil {
			return fmt.Errorf("--verify-now failed: %w", vErr)
		}
		defer vResp.Body.Close()
		if vResp.StatusCode != http.StatusOK {
			detail, _ := io.ReadAll(io.LimitReader(vResp.Body, 4<<10))
			return fmt.Errorf("control plane refused --verify-now (HTTP %d): %s", vResp.StatusCode, strings.TrimSpace(string(detail)))
		}
	}

	// 6. Poll device token endpoint per RFC 8628 section 3.5
	tokenURL := fmt.Sprintf("%s/api/v1/auth/oidc/device-token", *serverURL)
	tokenReqBody, _ := json.Marshal(map[string]string{
		"device_code": codeResp.DeviceCode,
		"asset_id":    policystore.ResolveAssetID(), // binds signed policy to this machine at enrollment
	})

	interval := time.Duration(codeResp.Interval) * time.Second
	if interval < 500*time.Millisecond {
		interval = 1 * time.Second
	}
	deadline := time.Now().Add(time.Duration(codeResp.ExpiresIn) * time.Second)

	var tokenResp oidcDeviceTokenResponse
	authenticated := false

	for time.Now().Before(deadline) {
		time.Sleep(interval)

		tResp, tErr := httpClient.Post(tokenURL, "application/json", bytes.NewReader(tokenReqBody))
		if tErr != nil {
			continue
		}

		if tResp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(tResp.Body).Decode(&tokenResp); err == nil && tokenResp.Status == "authorized" {
				authenticated = true
				tResp.Body.Close()
				break
			}
		}

		var errObj map[string]string
		_ = json.NewDecoder(tResp.Body).Decode(&errObj)
		tResp.Body.Close()

		if errObj["error"] == "expired_token" || errObj["error"] == "access_denied" {
			return fmt.Errorf("device authentication failed: %s", errObj["error"])
		}
	}

	if !authenticated {
		return fmt.Errorf("device authentication timed out waiting for approval")
	}

	// Resolve verified IdP provider from server response
	verifiedProvider := strings.ToLower(tokenResp.Provider)
	if verifiedProvider == "" {
		verifiedProvider = strings.ToLower(provider)
	}

	idpLabel = "Microsoft Entra ID"
	if strings.EqualFold(verifiedProvider, "okta") {
		idpLabel = "Okta Workforce Identity Cloud"
	} else if strings.EqualFold(verifiedProvider, "google") {
		idpLabel = "Google Identity"
	} else if strings.EqualFold(verifiedProvider, "github") {
		idpLabel = "GitHub Developer Identity"
	} else if strings.EqualFold(verifiedProvider, "generic") {
		idpLabel = "Corporate OpenID Connect (OIDC)"
	}

	// 7. Store credentials in ~/.ltd/credentials.json
	creds := StoredCredentials{
		ServerURL:    *serverURL,
		AgentID:      tokenResp.AgentID,
		AppID:        tokenResp.AppID,
		InstanceID:   tokenResp.InstanceID,
		BinaryHash:   binHash,
		SessionToken: tokenResp.SessionToken,
		AuthMode:     "oidc",
		UserEmail:    tokenResp.UserEmail,
		Department:   tokenResp.Department,
		Groups:       tokenResp.Groups,
		IdPProvider:  verifiedProvider,
		EnrolledAt:   time.Now().UTC(),
	}

	if err := os.MkdirAll(filepath.Dir(*configPath), 0700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	credsData, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize credentials: %w", err)
	}

	if err := os.WriteFile(*configPath, credsData, 0600); err != nil {
		return fmt.Errorf("failed to write credentials to %s: %w", *configPath, err)
	}

	// Pin the control plane's policy-signing key and this machine's asset id from the
	// authenticated enrollment. The user never sees or handles a key.
	pinPolicyEnrollment(tokenResp.PolicyKeyID, tokenResp.PolicyPublicKey, tokenResp.PolicyAssetID, *serverURL, tokenResp.SessionToken)
	warnPinBaseline()

	fmt.Println()
	fmt.Printf("[✓] Corporate Identity Verified via %s\n", idpLabel)
	fmt.Printf("    User Email:   %s\n", tokenResp.UserEmail)
	fmt.Printf("    Department:   %s\n", tokenResp.Department)
	fmt.Printf("    Workstation:  %s (%s, IP: %s)\n", hostname, strings.Title(devType), outboundIP)
	fmt.Printf("    Session ID:   %s\n", tokenResp.InstanceID)
	if tokenResp.PolicyAssetID != "" {
		fmt.Printf("    Machine id:   %s\n", tokenResp.PolicyAssetID)
	}
	fmt.Printf("[✓] Enrolled credentials saved to: %s\n", *configPath)
	fmt.Println("[✓] Local agent session is now bound to your corporate identity and ready for Cedar governance.")

	// Launch background supervisor daemon in user mode if not already running (skip if running under test runner or explicit --no-daemon)
	currentExe, _ := os.Executable()
	isTestRunner := strings.HasSuffix(strings.ToLower(currentExe), ".test.exe") ||
		strings.HasSuffix(strings.ToLower(currentExe), ".test") ||
		os.Getenv("BAP_TEST_MODE") == "1" ||
		os.Getenv("BAP_ENV") == "test" ||
		os.Getenv("LTD_TEST") == "1"
	if !*noDaemonFlag && !isTestRunner {
		if existing, err := ReadDaemonState(); err == nil && strings.TrimRight(existing.ServerURL, "/") != strings.TrimRight(*serverURL, "/") {
			if err := runDaemonStop(nil); err != nil {
				return fmt.Errorf("identity saved, but previous reporting daemon could not stop: %w", err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for isDaemonRunning() && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if isDaemonRunning() {
				return fmt.Errorf("identity saved, but previous reporting daemon is still running; restart it to use the enrolled control plane")
			}
		}
		if err := runDaemonStart([]string{"-server", *serverURL}); err != nil {
			return fmt.Errorf("identity saved, but background reporting failed to start: %w", err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for !isDaemonRunning() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if !isDaemonRunning() {
			return fmt.Errorf("identity saved, but reporting daemon did not become ready; run 'bapedge daemon start' and inspect 'bapedge daemon status'")
		}
		if isDaemonRunning() {
			if err := runDaemonSupervise(nil); err != nil {
				return fmt.Errorf("identity saved and daemon running, but crash supervisor unavailable: %w", err)
			}
			fmt.Println("[✓] Background reporting daemon running. Use 'bapedge daemon status' to verify delivery.")
		}
	}
	return nil
}

func isTokenExpired(tokenStr string) bool {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Try standard URL encoding with padding if raw fails
		payloadBytes, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return false
		}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err == nil && claims.Exp > 0 {
		return time.Now().Unix() > claims.Exp
	}
	return false
}
