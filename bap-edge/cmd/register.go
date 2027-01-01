package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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
	"bap-edge/pkg/version"
)

type RegisterRequest struct {
	Code            string `json:"one_time_code"`
	BinaryHash      string `json:"binary_hash"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	PublicKey       string `json:"public_key,omitempty"`
	InstanceID      string `json:"instance_id,omitempty"`
	AgentVersion    string `json:"agent_version,omitempty"`
	ProtocolVersion int    `json:"protocol_version,omitempty"`
	AssetID         string `json:"asset_id,omitempty"` // hardware-derived machine id, bound at enrollment
}

type RegisterResponse struct {
	AgentID                  string    `json:"agent_id"`
	AppID                    string    `json:"app_id"`
	InstanceID               string    `json:"instance_id,omitempty"`
	SPIFFEID                 string    `json:"spiffe_id,omitempty"`
	Status                   string    `json:"status"`
	UserEmail                string    `json:"user_email,omitempty"`
	ServerTime               time.Time `json:"server_time"`
	SessionToken             string    `json:"session_token"`
	ServerVersion            string    `json:"server_version,omitempty"`
	MinSupportedAgentVersion string    `json:"min_supported_agent_version,omitempty"`

	// Signed-policy trust anchor delivered by the authenticated enrollment.
	PolicyAssetID   string `json:"policy_asset_id,omitempty"`
	PolicyKeyID     string `json:"policy_key_id,omitempty"`
	PolicyPublicKey string `json:"policy_public_key,omitempty"`
}

type StoredCredentials struct {
	ServerURL    string    `json:"server_url"`
	AgentID      string    `json:"agent_id"`
	AppID        string    `json:"app_id"`
	InstanceID   string    `json:"instance_id,omitempty"`
	SPIFFEID     string    `json:"spiffe_id,omitempty"`
	Status       string    `json:"status"`
	BinaryHash   string    `json:"binary_hash"`
	SessionToken string    `json:"session_token"`
	AuthMode     string    `json:"auth_mode,omitempty"`
	UserEmail    string    `json:"user_email,omitempty"`
	Department   string    `json:"department,omitempty"`
	Groups       []string  `json:"groups,omitempty"`
	IdPProvider  string    `json:"idp_provider,omitempty"`
	EnrolledAt   time.Time `json:"enrolled_at"`
}

// DefaultCredentialsPath returns the path to credentials.json in .bapstate.
func DefaultCredentialsPath() string {
	return state.CredentialsPath()
}

// RunRegister executes the edge agent self-registration against bap-controlplane.
func RunRegister(args []string) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	epCfg := config.ResolveEndpoints()
	serverURL := fs.String("server", epCfg.ControlPlaneURL, "bap-controlplane URL")
	code := fs.String("code", "", "One-time registration code (e.g. LTD-OTC-XXXX or BAP-FLEET-XXXX)")
	devMode := fs.Bool("dev", false, "In development environments, request a dev OTC from the control plane with the administrator token")
	adminTokenFile := fs.String("admin-token-file", "", "File holding the administrator token for --dev (default: $BAP_ADMIN_TOKEN)")
	configPath := fs.String("config", DefaultCredentialsPath(), "Path to store enrolled credentials")
	customInstanceID := fs.String("instance-id", "", "Custom instance identifier (optional)")
	caCertPath := fs.String("ca-cert", os.Getenv("BAP_CA_CERT"), "Path to custom CA certificate for HTTPS verification")
	insecureTLS := fs.Bool("insecure", false, "Skip TLS certificate verification (development only)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireInsecureTLSGrant(*insecureTLS, *serverURL); err != nil {
		return err
	}

	// In dev mode, if no OTC was explicitly supplied, auto-request one from control plane
	if *code == "" && *devMode {
		devOTCUrl := fmt.Sprintf("%s/api/v1/auth/otc/dev-request", *serverURL)
		host, _ := os.Hostname()
		user := os.Getenv("USERNAME")
		if user == "" {
			user = os.Getenv("USER")
		}
		if user == "" {
			user = "developer"
		}
		email := fmt.Sprintf("%s@internal.local", user)
		devType := "desktop"
		if runtime.GOOS == "linux" {
			devType = "server"
		}
		devTitle := "Desktop"
		if devType == "server" {
			devTitle = "Server"
		}
		agentName := fmt.Sprintf("%s @ %s (%s Workstation)", email, host, devTitle)

		reqBody, _ := json.Marshal(map[string]string{
			"app_id":      "workstation-" + devType,
			"owner_email": email,
			"agent_name":  agentName,
			"hostname":    host,
			"device_type": devType,
			"os":          runtime.GOOS,
			"arch":        runtime.GOARCH,
		})
		adminToken, err := readAdminToken("register --dev", *adminTokenFile)
		if err != nil {
			return err
		}
		resp, err := postAsAdmin(httptransport.New(10*time.Second), devOTCUrl, adminToken, reqBody, *insecureTLS)
		if err != nil {
			return fmt.Errorf("failed to request dev OTC from %s: %w", devOTCUrl, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
			return fmt.Errorf("dev OTC refused (HTTP %d): %s. It needs a valid administrator token and a control plane in dev mode; otherwise obtain a one-time code from an administrator or use 'bapedge login'",
				resp.StatusCode, strings.TrimSpace(string(detail)))
		}
		if resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("control plane returned status %d on dev OTC request", resp.StatusCode)
		}
		var devResp struct {
			Code string `json:"one_time_code"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&devResp); err != nil || devResp.Code == "" {
			return fmt.Errorf("failed to parse dev OTC response: %w", err)
		}
		*code = devResp.Code
		fmt.Printf("[+] Auto-acquired development OTC: %s\n", *code)
	}

	if *code == "" && len(fs.Args()) > 0 {
		*code = strings.TrimSpace(fs.Args()[0])
	}

	if *code == "" {
		return fmt.Errorf("missing required registration code (usage: bap register <CODE> or bap register --code <CODE> or bap register --dev)")
	}

	// 1. Identify running binary and compute SHA-256 hash for attestation
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}

	binHash, err := attest.ComputeFileSHA256(exePath)
	if err != nil {
		return fmt.Errorf("failed to compute binary hash for %q: %w", exePath, err)
	}

	hostname, _ := os.Hostname()

	// The proof key grants are bound to (ADR-012); kept across re-enrollment.
	proofKey, err := proofkey.LoadOrCreate()
	if err != nil {
		return fmt.Errorf("proof key: %w", err)
	}
	reqBody := RegisterRequest{
		PublicKey:       proofkey.PublicKeyB64(proofKey),
		Code:            *code,
		BinaryHash:      binHash,
		Hostname:        hostname,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		InstanceID:      *customInstanceID,
		AgentVersion:    version.Version,
		ProtocolVersion: 1,
		AssetID:         policystore.ResolveAssetID(),
	}

	reqBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to encode registration payload: %w", err)
	}

	// Configure TLS client with embedded Root CA support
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

	endpoint := fmt.Sprintf("%s/api/v1/agents/register", *serverURL)
	resp, err := httpClient.Post(endpoint, "application/json", bytes.NewReader(reqBytes))
	if err != nil {
		return fmt.Errorf("connection to control plane failed at %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registration rejected (status %d): %s", resp.StatusCode, string(respBody))
	}

	var regResp RegisterResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return fmt.Errorf("failed to parse registration response: %w", err)
	}

	// 2. Save credentials to disk
	creds := StoredCredentials{
		ServerURL:    *serverURL,
		AgentID:      regResp.AgentID,
		AppID:        regResp.AppID,
		InstanceID:   regResp.InstanceID,
		SPIFFEID:     regResp.SPIFFEID,
		Status:       regResp.Status,
		BinaryHash:   binHash,
		SessionToken: regResp.SessionToken,
		AuthMode:     "otc",
		UserEmail:    regResp.UserEmail,
		EnrolledAt:   time.Now().UTC(),
	}

	if err := os.MkdirAll(filepath.Dir(*configPath), 0700); err != nil {
		return fmt.Errorf("failed to create config dir: %w", err)
	}

	credsData, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to format credentials: %w", err)
	}

	if err := os.WriteFile(*configPath, credsData, 0600); err != nil {
		return fmt.Errorf("failed to write credentials to %s: %w", *configPath, err)
	}

	// 3. Pin the signing key + asset id handed out by this authenticated enrollment, then cache
	// the initial signed policy bundle. (No key step exists for the user.)
	pinPolicyEnrollment(regResp.PolicyKeyID, regResp.PolicyPublicKey, regResp.PolicyAssetID, *serverURL, regResp.SessionToken)
	warnPinBaseline()
	policyStore := policystore.New("")
	policyStore.SetAuthToken(regResp.SessionToken)
	bundle, _, syncErr := policyStore.SyncWithServer(*serverURL, regResp.AgentID, 3*time.Second)
	policySynced := syncErr == nil

	fmt.Println("==================================================")
	fmt.Println("  Bounded Authority Plane (BAP) Agent Enrolled!")
	fmt.Println("==================================================")
	if regResp.PolicyAssetID != "" {
		// The dashboard asks for this id before it changes anything for this machine only.
		fmt.Printf("  Machine id:  %s\n", regResp.PolicyAssetID)
	}
	fmt.Printf("Agent ID:      %s\n", regResp.AgentID)
	fmt.Printf("App ID:        %s\n", regResp.AppID)
	if regResp.InstanceID != "" {
		fmt.Printf("Instance ID:   %s\n", regResp.InstanceID)
	}
	if regResp.SPIFFEID != "" {
		fmt.Printf("SPIFFE ID:     %s\n", regResp.SPIFFEID)
	}
	fmt.Printf("Status:        %s\n", regResp.Status)
	fmt.Printf("Binary Hash:   %s\n", binHash)
	fmt.Printf("Credentials:   %s\n", *configPath)
	if policySynced {
		fmt.Printf("Policy Synced: Version %d (Cached in %s)\n", bundle.Version, policyStore.Directory())
	}
	fmt.Println("==================================================")

	return nil
}
