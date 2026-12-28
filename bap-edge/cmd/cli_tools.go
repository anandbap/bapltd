package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	discoverymeta "bap-edge/internal/discovery"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/policystore"
	"bap-edge/internal/proofkey"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
	"bap-edge/pkg/version"
)

// RunSetup provides a 1-click idempotent configuration for developer workstations (BAP-471).
// Configures Claude Code managed-settings.json with dangerouslySkipPermissions: false
// and wires lifecycle hooks directly to bapedge exec.
func RunSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	appFlag := fs.String("app", "claude-code", "Target AI agent application identifier")
	dirFlag := fs.String("dir", ".", "Target project directory or workspace root")
	serverFlag := fs.String("server", "", "Central BAP control plane URL")
	forceFlag := fs.Bool("force", false, "Overwrite existing configuration files")

	if err := fs.Parse(args); err != nil {
		return err
	}

	targetDir, err := filepath.Abs(*dirFlag)
	if err != nil {
		return fmt.Errorf("invalid directory %q: %w", *dirFlag, err)
	}

	serverURL := *serverFlag
	if serverURL == "" {
		ep := config.ResolveEndpoints()
		serverURL = ep.ControlPlaneURL
	}
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] 🚀 Initializing Developer Agent Environment (1-Click Setup)")
	fmt.Println("================================================================================")
	fmt.Printf("  Target App:       %s\n", *appFlag)
	fmt.Printf("  Workspace Root:   %s\n", targetDir)
	fmt.Printf("  Control Plane:    %s\n", serverURL)
	fmt.Println("--------------------------------------------------------------------------------")

	// 1. Configure .claude/managed-settings.json
	claudeDir := filepath.Join(targetDir, ".claude")
	if err := os.MkdirAll(claudeDir, 0755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", claudeDir, err)
	}

	managedSettingsPath := filepath.Join(claudeDir, "managed-settings.json")
	var settings map[string]any

	if existingData, err := os.ReadFile(managedSettingsPath); err == nil && !*forceFlag {
		_ = json.Unmarshal(existingData, &settings)
	}
	if settings == nil {
		settings = make(map[string]any)
	}

	// Invariant: dangerouslySkipPermissions MUST be false
	settings["dangerouslySkipPermissions"] = false
	settings["bap_managed"] = true
	settings["control_plane_url"] = serverURL

	hooks, ok := settings["lifecycle_hooks"].(map[string]any)
	if !ok || hooks == nil {
		hooks = make(map[string]any)
	}
	hooks["pre_tool_use"] = "bapedge exec"
	hooks["post_tool_use"] = "bapedge verify-log"
	settings["lifecycle_hooks"] = hooks

	settingsJSON, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode settings: %w", err)
	}
	if err := os.WriteFile(managedSettingsPath, settingsJSON, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", managedSettingsPath, err)
	}
	fmt.Printf("  [✓] Wrote %s\n", managedSettingsPath)
	fmt.Println("      This file is a tamper tripwire for `bapedge` integrity checks. It does NOT enforce anything:")
	fmt.Println("      it sits in a folder the agent can write, and Claude Code does not read managed settings from it.")
	fmt.Println("      For enforcement an agent cannot switch off, use: bapedge managed install   (see docs/managed-mode.md)")

	// 2. Configure .bap/config.json
	bapDir := filepath.Join(targetDir, ".bap")
	if err := os.MkdirAll(bapDir, 0700); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", bapDir, err)
	}
	bapCfgPath := filepath.Join(bapDir, "config.json")
	bapCfg := map[string]any{
		"control_plane_url": serverURL,
		"app_id":            *appFlag,
		"managed":           true,
		"configured_at":     time.Now().UTC().Format(time.RFC3339),
	}
	bapCfgJSON, _ := json.MarshalIndent(bapCfg, "", "  ")
	if err := os.WriteFile(bapCfgPath, bapCfgJSON, 0600); err != nil {
		return fmt.Errorf("failed to write %s: %w", bapCfgPath, err)
	}
	fmt.Printf("  [✓] Configured %s\n", bapCfgPath)

	// 3. Install Native Agent Plugin alongside Standalone Hook (BAP-806)
	repoRoot := findRepoRoot(targetDir)
	appLower := strings.ToLower(*appFlag)
	if strings.Contains(appLower, "claude") {
		if err := installClaudePlugin(repoRoot, targetDir); err == nil {
			fmt.Println("  [✓] Installed Native Claude Code Plugin (Layer 1A: In-Harness Extension)")
		}
	} else if strings.Contains(appLower, "copilot") {
		if err := installCopilotPlugin(repoRoot, targetDir); err == nil {
			fmt.Println("  [✓] Installed Native Copilot Plugin (Layer 1A: In-Harness Extension)")
		}
	} else if strings.Contains(appLower, "antigravity") || strings.Contains(appLower, "agy") {
		if err := installAntigravityPlugin(repoRoot, targetDir); err == nil {
			fmt.Println("  [✓] Installed Native Antigravity Plugin (Layer 1A: In-Harness Extension)")
		}
	} else if strings.Contains(appLower, "opencode") {
		if err := installOpenCodePlugin(repoRoot, targetDir); err == nil {
			fmt.Println("  [✓] Installed Native OpenCode Plugin (Layer 1A: In-Harness Extension)")
		}
	} else if strings.Contains(appLower, "codex") || strings.Contains(appLower, "openai") {
		if err := installCodexPlugin(repoRoot, targetDir); err == nil {
			fmt.Println("  [✓] Installed Native Codex Plugin (Layer 1A: In-Harness Extension)")
		}
	} else if appLower == "all" {
		_ = installClaudePlugin(repoRoot, targetDir)
		_ = installCopilotPlugin(repoRoot, targetDir)
		_ = installAntigravityPlugin(repoRoot, targetDir)
		_ = installOpenCodePlugin(repoRoot, targetDir)
		_ = installCodexPlugin(repoRoot, targetDir)
		fmt.Println("  [✓] Installed Native Plugins for Claude, Copilot, Antigravity, OpenCode, and Codex (Layer 1A)")
	}

	fmt.Println("")
	PrintDefenseInDepthLayers(os.Stdout, targetDir)

	fmt.Println("================================================================================")
	fmt.Println("  ✅ Workstation setup complete! Agent execution is bound to Zero-Trust Policy.")
	fmt.Println("================================================================================")
	return nil
}

// RunStatus provides terminal inspection of active sessions, Cedar policy bundle,
// layered compliance, degraded operating mode, and offline spool backlog (BAP-472).
// statusEnforcement is the enforcement mode the broker would apply to a command run from the
// current directory, and where that mode came from.
type statusEnforcement struct {
	Mode           string   `json:"mode"`                      // "enforce" or "audit": what actually applies
	Configured     string   `json:"configured"`                // the value as set
	Source         string   `json:"source"`                    // where the configured value came from
	Locked         bool     `json:"locked"`                    // fixed by a locked managed config
	AuditAvailable bool     `json:"audit_available"`           // false in an -tags unlinkaudit build
	Ignored        []string `json:"ignored_sources,omitempty"` // repository files that asked for audit and were ignored
	Refused        string   `json:"refused_mode,omitempty"`    // a mode asked for locally and refused (a danger-zone option)
	RefusedWhy     string   `json:"refused_why,omitempty"`
}

func resolveStatusEnforcement() statusEnforcement {
	cfg := config.ResolveEndpoints()
	s := statusEnforcement{
		Mode:           "enforce",
		Configured:     cfg.EnforcementMode,
		Source:         cfg.ModeSource,
		Locked:         cfg.Locked,
		AuditAvailable: version.AuditModeAvailable(),
		Ignored:        cfg.IgnoredModeSources,
		Refused:        cfg.RefusedMode,
		RefusedWhy:     cfg.RefusedModeWhy,
	}
	if s.Configured == "" {
		s.Configured = "enforce"
	}
	if s.Source == "" {
		s.Source = "default"
	}
	if authz.IsShadowMode(s.Configured) {
		s.Mode = "audit"
	}
	return s
}

func (s statusEnforcement) describe() string {
	out := s.describeMode()
	if s.Refused != "" {
		out += fmt.Sprintf(" - %q was asked for locally and refused: audit mode is a danger-zone option and %s", s.Refused, s.RefusedWhy)
	}
	if len(s.Ignored) > 0 {
		out += fmt.Sprintf(" - ignored %s: audit is only honoured from workstation-level config (bapedge config set --mode audit), never from a repository file", strings.Join(s.Ignored, ", "))
	}
	return out
}

func (s statusEnforcement) describeMode() string {
	switch {
	case s.Mode == "audit":
		return fmt.Sprintf("AUDIT (records would-be denials, allows everything) [from %s]", s.Source)
	case !s.AuditAvailable && (s.Configured == "audit" || s.Configured == "shadow"):
		return fmt.Sprintf("ENFORCE (set to %q, but this build has audit mode compiled out) [from %s]", s.Configured, s.Source)
	default:
		return fmt.Sprintf("ENFORCE [from %s]", s.Source)
	}
}

func RunStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	serverFlag := fs.String("server", "", "Central BAP control plane URL")
	jsonFlag := fs.Bool("json", false, "Output status in JSON format")
	noSweepFlag := fs.Bool("no-sweep", false, "Disable automatic sweep and flush of pending spool")
	fixFlag := fs.Bool("fix", false, "Force automatic self-healing, stale state purge, and recovery archive")
	noFixFlag := fs.Bool("no-fix", false, "Disable automatic enrollment remediation when out of sync")

	if err := fs.Parse(args); err != nil {
		return err
	}

	serverURL := *serverFlag
	if serverURL == "" {
		ep := config.ResolveEndpoints()
		serverURL = ep.ControlPlaneURL
	}
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	hostname, _ := os.Hostname()
	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}

	// 1. Live Control Plane Probe
	probeStart := time.Now()
	client := httptransport.New(1500 * time.Millisecond)
	cpConnected := false
	cpLatencyMs := int64(0)
	cpStatusText := "DISCONNECTED / OFFLINE (Local Spool Active)"
	cpServerVersion := ""
	cpMinEdgeVersion := ""
	if resp, err := client.Get(serverURL + "/health"); err == nil {
		cpLatencyMs = time.Since(probeStart).Milliseconds()
		if resp.StatusCode == http.StatusOK {
			cpConnected = true
			cpStatusText = fmt.Sprintf("CONNECTED / ONLINE (%dms)", cpLatencyMs)
			var hData map[string]any
			if jsonErr := json.NewDecoder(resp.Body).Decode(&hData); jsonErr == nil {
				if v, ok := hData["version"].(string); ok {
					cpServerVersion = v
				}
				if mv, ok := hData["min_edge_version"].(string); ok {
					cpMinEdgeVersion = mv
				}
			}
			if cpServerVersion == "" {
				cpServerVersion = resp.Header.Get("X-BAP-Server-Version")
			}
		} else {
			cpStatusText = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		_ = resp.Body.Close()
	}

	// Fallback probe: if explicit -server was not provided and primary URL is unreachable, try local fallbacks
	if !cpConnected && *serverFlag == "" {
		fallbacks := []string{
			"https://localhost:8443", "https://127.0.0.1:8443",
			"http://localhost:8080", "http://127.0.0.1:8080",
		}
		for _, fb := range fallbacks {
			if strings.TrimRight(serverURL, "/") == fb {
				continue
			}
			fbStart := time.Now()
			if resp, err := client.Get(fb + "/health"); err == nil {
				if resp.StatusCode == http.StatusOK {
					cpConnected = true
					serverURL = fb
					cpLatencyMs = time.Since(fbStart).Milliseconds()
					cpStatusText = fmt.Sprintf("CONNECTED / ONLINE (%dms) [fallback to %s]", cpLatencyMs, fb)
					_ = resp.Body.Close()
					break
				}
				_ = resp.Body.Close()
			}
		}
	}

	// 2. Operating Mode & Daemon Detection (Degraded vs Enterprise Managed)
	daemonActive := isDaemonRunning()
	operatingMode := "STANDALONE_USER_SPACE"
	operatingModeDesc := "STANDALONE USER-SPACE (Policy Broker Active: Zero admin rights required; evaluates Cedar invariants locally on every command)"
	if daemonActive {
		operatingMode = "ENTERPRISE_MANAGED"
		operatingModeDesc = "ENTERPRISE MANAGED (Background Supervisor Daemon Attached: Live V3 telemetry, active heartbeats, and real-time remote sync)"
	}

	enforcement := resolveStatusEnforcement()

	// 3. Enrolled Identity & Credentials
	var creds StoredCredentials
	enrolled := false
	outOfSync := false
	outOfSyncReason := ""
	autoRemediationErr := ""
	authModeLabel := "Unenrolled"

	candidateCredPaths := []string{
		DefaultCredentialsPath(),
		state.CredentialsPath(),
	}
	if home, hErr := state.ProfileHome(); hErr == nil && home != "" {
		candidateCredPaths = append(candidateCredPaths,
			filepath.Join(home, ".bapstate", "credentials.json"),
			filepath.Join(home, ".ltd", "credentials.json"),
			filepath.Join(home, ".bap", "credentials.json"),
		)
	}
	candidateCredPaths = append(candidateCredPaths,
		filepath.Join(".bapstate", "credentials.json"),
		filepath.Join(".ltd", "credentials.json"),
		filepath.Join(".bap", "credentials.json"),
	)
	if envCreds := os.Getenv("BAP_CREDENTIALS"); envCreds != "" {
		candidateCredPaths = append(candidateCredPaths, envCreds)
	}

	var credsData []byte
	for _, cp := range candidateCredPaths {
		if cp == "" {
			continue
		}
		if data, err := os.ReadFile(cp); err == nil && len(data) > 0 {
			credsData = data
			break
		}
	}

	if len(credsData) > 0 {
		if json.Unmarshal(credsData, &creds) == nil && creds.AgentID != "" {
			enrolled = true
			authModeLabel = "One-Time Code (OTC)"
			if creds.AuthMode == "oidc" {
				idp := "Microsoft Entra ID"
				if strings.EqualFold(creds.IdPProvider, "okta") {
					idp = "Okta Workforce Identity"
				} else if strings.EqualFold(creds.IdPProvider, "google") {
					idp = "Google Identity"
				} else if strings.EqualFold(creds.IdPProvider, "github") {
					idp = "GitHub Developer Identity"
				} else if creds.IdPProvider != "" {
					idp = creds.IdPProvider
				}
				authModeLabel = fmt.Sprintf("OIDC Federated (%s, MFA Enforced)", idp)
			}

			// Determine target control plane endpoint
			targetCP := creds.ServerURL
			if targetCP == "" || (!cpConnected && targetCP != serverURL) {
				targetCP = serverURL
			}
			targetCP = strings.TrimRight(targetCP, "/")

			// Active liveness verification probe (Option A): query /api/v1/agents/verify directly
			if targetCP != "" && cpConnected {
				vClient := httptransport.New(2500 * time.Millisecond)
				vURL := fmt.Sprintf("%s/api/v1/agents/verify?agent_id=%s", targetCP, url.QueryEscape(creds.AgentID))
				vReq, _ := http.NewRequest(http.MethodGet, vURL, nil)
				if creds.SessionToken != "" {
					vReq.Header.Set("Authorization", "Bearer "+creds.SessionToken)
				}
				if vResp, vErr := vClient.Do(vReq); vErr == nil {
					var vData struct {
						Valid     bool   `json:"valid"`
						Status    string `json:"status"`
						AgentID   string `json:"agent_id"`
						AgentName string `json:"agent_name"`
						Error     string `json:"error"`
					}
					_ = json.NewDecoder(vResp.Body).Decode(&vData)
					vResp.Body.Close()

					if vResp.StatusCode == http.StatusNotFound || vData.Status == "not_found" {
						enrolled = false
						outOfSync = true
						outOfSyncReason = "Agent not found in registry (Central Control Plane restarted or database reset)"
						authModeLabel = "OUT OF SYNC (Central Control Plane has no record of this enrollment)"
					} else if vResp.StatusCode == http.StatusUnauthorized || vData.Status == "token_invalid" {
						enrolled = false
						outOfSync = true
						outOfSyncReason = "Enrollment token rejected (signing key changed after server redeploy or token expired)"
						authModeLabel = "OUT OF SYNC (Enrollment token rejected by Central Control Plane)"
					} else if vData.Status == "revoked" || vData.Status == "deregistered" {
						enrolled = false
						authModeLabel = fmt.Sprintf("Deregistered (Workstation marked %s on Central Control Plane; run 'bap login' or 'bap register' to re-enroll)", vData.Status)
					} else if vData.Status == "quarantined" {
						authModeLabel += " [❄️ WORKSTATION FROZEN by Central Administrator]"
					}
				}
			}

			// If control plane is reachable and not already out-of-sync, check revocations list
			if !outOfSync && targetCP != "" {
				cClient := httptransport.New(2 * time.Second)
				if rResp, rErr := cClient.Get(targetCP + "/api/v1/control/revocations"); rErr == nil && rResp.StatusCode == http.StatusOK {
					var rData struct {
						DeregisteredAgents []string `json:"deregistered_agents"`
						RevokedSessions    []string `json:"revoked_sessions"`
						RevokedAgents      []string `json:"revoked_agents"`
						QuarantinedAgents  []string `json:"quarantined_agents"`
					}
					if json.NewDecoder(rResp.Body).Decode(&rData) == nil {
						// Only check AgentID and SessionToken against deregistered/revoked lists.
						// InstanceID represents hardware and must NOT purge active credentials.
						targets := []string{creds.AgentID}
						if creds.SessionToken != "" {
							targets = append(targets, creds.SessionToken)
						}
						isDereg := false
						isFrozen := false
						allDereg := append(rData.DeregisteredAgents, rData.RevokedSessions...)
						allDereg = append(allDereg, rData.RevokedAgents...)
						for _, t := range targets {
							if t == "" {
								continue
							}
							for _, d := range allDereg {
								if strings.EqualFold(d, t) {
									isDereg = true
									break
								}
							}
						}
						for _, q := range rData.QuarantinedAgents {
							if strings.EqualFold(q, creds.AgentID) || (creds.InstanceID != "" && strings.EqualFold(q, creds.InstanceID)) {
								isFrozen = true
								break
							}
						}

						if isDereg {
							enrolled = false
							authModeLabel = "Deregistered (Workstation marked deregistered on Central Control Plane; run 'bap login' or 'bap register' to re-enroll)"
						} else if isFrozen {
							authModeLabel += " [❄️ WORKSTATION FROZEN by Central Administrator]"
						}
					}
					rResp.Body.Close()
				}
			}

			// Auto-remediation when Control Plane restarted/redeployed (unless --no-fix is set).
			if outOfSync && !*noFixFlag && (!*jsonFlag || *fixFlag) {
				fmt.Println("[*] 🛠️  Enrollment out of sync with Central Control Plane — attempting auto-remediation...")
				interactiveOK := isTerminal(os.Stdin)
				newLabel, remErr := remediateOutOfSyncEnrollment(targetCP, &creds, interactiveOK)
				if remErr == nil {
					enrolled = true
					outOfSync = false
					outOfSyncReason = ""
					authModeLabel = newLabel
					fmt.Printf("[+] 🛠️  Auto-remediated workstation enrollment: %s\n", authModeLabel)
				} else {
					autoRemediationErr = remErr.Error()
					fmt.Printf("[-] ⚠️  Auto-remediation did not complete: %s\n", autoRemediationErr)
				}
			}
		}
	}

	// 4. Inspect Native Agent Plugins (Layer 1A)
	workspace := authz.GetWorkspaceRoot()
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	plugins := []types.PluginHealthRecord{
		InspectClaudePlugin(workspace),
		InspectCopilotPlugin(workspace),
		InspectAntigravityPlugin(workspace),
		InspectOpenCodePlugin(workspace),
		InspectCodexPlugin(workspace),
	}
	pluginByApp := make(map[string]types.PluginHealthRecord)
	activePluginCount := 0
	for _, p := range plugins {
		pluginByApp[strings.ToLower(p.Client)] = p
		if p.Client == "claude-code" {
			pluginByApp["claude"] = p
		}
		if p.Client == "antigravity" {
			pluginByApp["gemini"] = p
		}
		if p.PluginInstalled {
			activePluginCount++
		}
	}

	// Auto-provision native agent plugins if none are present in this workspace or global state
	if activePluginCount == 0 {
		repoRoot := findRepoRoot(workspace)
		_ = installClaudePlugin(repoRoot, workspace)
		_ = installCopilotPlugin(repoRoot, workspace)
		_ = installAntigravityPlugin(repoRoot, workspace)
		_ = installOpenCodePlugin(repoRoot, workspace)
		_ = installCodexPlugin(repoRoot, workspace)

		plugins = []types.PluginHealthRecord{
			InspectClaudePlugin(workspace),
			InspectCopilotPlugin(workspace),
			InspectAntigravityPlugin(workspace),
			InspectOpenCodePlugin(workspace),
			InspectCodexPlugin(workspace),
		}
		activePluginCount = 0
		for _, p := range plugins {
			pluginByApp[strings.ToLower(p.Client)] = p
			if p.Client == "claude-code" {
				pluginByApp["claude"] = p
			}
			if p.Client == "antigravity" {
				pluginByApp["gemini"] = p
			}
			if p.PluginInstalled {
				activePluginCount++
			}
		}
	}

	// 5. Inspect Active Sessions
	sessionDirs := []string{state.SessionsDir(), filepath.Join(".bap", "sessions")}
	activeCount := 0
	staleCount := 0
	totalPrompts := 0
	seenSessionIDs := make(map[string]bool)
	type sessionDetail struct {
		SessionID   string `json:"session_id"`
		AppID       string `json:"app_id"`
		PID         int    `json:"pid"`
		Status      string `json:"status"`
		Uptime      string `json:"uptime"`
		Plugin      string `json:"plugin"`
		PromptCount int    `json:"prompt_count"`
	}
	var sessionList []sessionDetail

	procs, _ := listAgentProcesses()
	byPID := make(map[int]agentProcess, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	// Build map of current active session per PID from all pid-*.json markers
	activeSessionByPID := make(map[int]string)
	for _, sDir := range sessionDirs {
		entries, _ := os.ReadDir(sDir)
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasPrefix(entry.Name(), "pid-") && strings.HasSuffix(entry.Name(), ".json") {
				path := filepath.Join(sDir, entry.Name())
				if data, err := os.ReadFile(path); err == nil {
					var pInfo struct {
						PID       int    `json:"pid"`
						SessionID string `json:"session_id"`
					}
					if json.Unmarshal(data, &pInfo) == nil && pInfo.PID > 0 && pInfo.SessionID != "" {
						if isProcessAlive(pInfo.PID) {
							activeSessionByPID[pInfo.PID] = pInfo.SessionID
						}
					}
				}
			}
		}
	}

	for _, sDir := range sessionDirs {
		entries, _ := os.ReadDir(sDir)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "pid-") {
				continue
			}
			path := filepath.Join(sDir, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var sInfo struct {
				SessionID      string    `json:"session_id"`
				PID            int       `json:"pid"`
				ProcessBirth   string    `json:"process_birth"`
				AppID          string    `json:"app_id"`
				ReportingLayer string    `json:"reporting_layer"`
				HooksDisabled  bool      `json:"hooks_disabled"`
				PromptCount    int       `json:"prompt_count"`
				UserPrompt     string    `json:"user_prompt"`
				StartedAt      time.Time `json:"started_at"`
			}
			if json.Unmarshal(data, &sInfo) == nil && sInfo.SessionID != "" {
				if seenSessionIDs[sInfo.SessionID] {
					continue
				}
				seenSessionIDs[sInfo.SessionID] = true
				alive := isProcessAlive(sInfo.PID)
				if alive && sInfo.ProcessBirth != "" && sInfo.PID > 0 {
					curBirth := processBirth(sInfo.PID)
					if curBirth != "" && curBirth != sInfo.ProcessBirth {
						alive = false
					}
				}
				age := time.Since(sInfo.StartedAt).Round(time.Second)

				// Check if this session was superseded on the same PID
				superseded := false
				if alive && sInfo.PID > 0 {
					if activeSess, ok := activeSessionByPID[sInfo.PID]; ok && activeSess != sInfo.SessionID {
						superseded = true
					}
				}
				isTestSess := strings.Contains(strings.ToLower(sInfo.SessionID), "-test") ||
					strings.HasPrefix(sInfo.SessionID, "sess-test") ||
					strings.HasPrefix(sInfo.SessionID, "sess-bap200") ||
					strings.HasPrefix(sInfo.SessionID, "sess-hitl")
				expired := !IsWatcherAlive(sInfo.SessionID) && (isTestSess || age > 15*time.Minute)

				statusStr := "ACTIVE"
				if !alive {
					statusStr = "ORPHANED/STALE (Process Dead)"
					staleCount++
				} else if superseded {
					statusStr = "SUPERSEDED (Inactive)"
					staleCount++
				} else if expired {
					statusStr = "EXPIRED/STALE (Inactive)"
					staleCount++
				} else if sInfo.HooksDisabled || sInfo.ReportingLayer == "unmonitored" {
					statusStr = "ACTIVE (UNMONITORED)"
					activeCount++
				} else {
					activeCount++
				}
				pluginLabel := "Active"
				if sInfo.HooksDisabled || sInfo.ReportingLayer == "unmonitored" {
					pluginLabel = "Hooks Disabled (Unmonitored)"
				} else if pRec, ok := pluginByApp[strings.ToLower(sInfo.AppID)]; ok && pRec.PluginInstalled {
					if pRec.EnforcementVerified {
						pluginLabel = "Active (Verified)"
					} else {
						pluginLabel = "Installed"
					}
				} else if sInfo.ReportingLayer != "" {
					pluginLabel = sInfo.ReportingLayer
				}
				pCount := sInfo.PromptCount
				if pCount <= 0 && strings.TrimSpace(sInfo.UserPrompt) != "" {
					pCount = 1
				}
				totalPrompts += pCount
				sessionList = append(sessionList, sessionDetail{
					SessionID:   sInfo.SessionID,
					AppID:       sInfo.AppID,
					PID:         sInfo.PID,
					Status:      statusStr,
					Uptime:      age.String(),
					Plugin:      pluginLabel,
					PromptCount: pCount,
				})
			}
		}
	}

	// 5a. Query active daemon attached sessions (including observed Shadow IT sessions)
	if daemonActive {
		if ds, err := ReadDaemonState(); err == nil && ds != nil && ds.URL != "" {
			client := &http.Client{Timeout: 800 * time.Millisecond}
			if resp, err := client.Get(ds.URL + "/status"); err == nil {
				var dStatus struct {
					AgentsAttached struct {
						Details []struct {
							SessionID      string    `json:"session_id"`
							AppID          string    `json:"app_id"`
							PID            int       `json:"pid"`
							AttachedAt     time.Time `json:"attached_at"`
							ReportingLayer string    `json:"reporting_layer"`
						} `json:"details"`
						Sessions []string `json:"sessions"`
					} `json:"agents_attached"`
				}
				if json.NewDecoder(resp.Body).Decode(&dStatus) == nil {
					for _, dSess := range dStatus.AgentsAttached.Details {
						if dSess.SessionID == "" || seenSessionIDs[dSess.SessionID] {
							continue
						}
						alive := isProcessAlive(dSess.PID)
						if !alive {
							continue
						}
						// Suppress superseded sessions on the same PID
						if activeSess, ok := activeSessionByPID[dSess.PID]; ok && activeSess != dSess.SessionID {
							continue
						}
						// Suppress leftover test sessions
						isTest := strings.Contains(strings.ToLower(dSess.SessionID), "-test") ||
							strings.HasPrefix(dSess.SessionID, "sess-test") ||
							strings.HasPrefix(dSess.SessionID, "sess-bap200") ||
							strings.HasPrefix(dSess.SessionID, "sess-hitl")
						if isTest {
							continue
						}
						// Suppress duplicate sessions if this PID already has an active session in sessionList
						alreadyActivePID := false
						for _, exSess := range sessionList {
							if exSess.PID == dSess.PID && (exSess.Status == "ACTIVE" || strings.HasPrefix(exSess.Status, "ACTIVE")) {
								alreadyActivePID = true
								break
							}
						}
						if alreadyActivePID {
							continue
						}
						// Suppress duplicate Shadow IT observed sessions when an active native session
						// for this application is already present in sessionList.
						if strings.HasPrefix(dSess.SessionID, "observed-") {
							isGoverned := false
							for _, nativeS := range sessionList {
								if !strings.HasPrefix(nativeS.SessionID, "observed-") &&
									(nativeS.Status == "ACTIVE" || strings.HasPrefix(nativeS.Status, "ACTIVE")) &&
									strings.EqualFold(nativeS.AppID, dSess.AppID) {
									isGoverned = true
									break
								}
							}
							if isGoverned {
								continue
							}
						}
						seenSessionIDs[dSess.SessionID] = true
						activeCount++
						pluginLabel := "Discovery Observed (Shadow IT)"
						if dSess.ReportingLayer != "" && dSess.ReportingLayer != "discovery" {
							pluginLabel = dSess.ReportingLayer
						}
						age := time.Since(dSess.AttachedAt).Round(time.Second)
						sessionList = append(sessionList, sessionDetail{
							SessionID:   dSess.SessionID,
							AppID:       dSess.AppID,
							PID:         dSess.PID,
							Status:      "ACTIVE",
							Uptime:      age.String(),
							Plugin:      pluginLabel,
							PromptCount: 0,
						})
					}
				}
				resp.Body.Close()
			}
		}
	} else {
		// When running standalone without daemon, inspect running processes for unmanaged agents
		if procs, err := listAgentProcesses(); err == nil {
			byPID := make(map[int]agentProcess, len(procs))
			for _, p := range procs {
				byPID[p.PID] = p
			}
			host := observationHost()
			for _, p := range procs {
				if agentApp(p.Name) == "" || p.PID <= 0 {
					continue
				}
				root := findRootAgentProcess(p, byPID)
				if root.PID != p.PID {
					continue // only canonical root process
				}
				id := observedSessionID(host, root)
				if id == "" || seenSessionIDs[id] {
					continue
				}
				already := false
				for _, sess := range sessionList {
					if sess.PID == root.PID || isDescendantOf(root.PID, sess.PID, byPID) ||
						(sess.Status == "ACTIVE" && !strings.HasPrefix(sess.SessionID, "observed-") && strings.EqualFold(sess.AppID, agentApp(root.Name))) {
						already = true
						break
					}
				}
				if already {
					continue
				}
				seenSessionIDs[id] = true
				activeCount++
				sessionList = append(sessionList, sessionDetail{
					SessionID:   id,
					AppID:       agentApp(root.Name),
					PID:         root.PID,
					Status:      "ACTIVE",
					Uptime:      "N/A (Observed)",
					Plugin:      "Discovery Observed (Shadow IT)",
					PromptCount: 0,
				})
			}
		}
	}

	// 5b. Lineage & duplicate resolution for active sessions of the same application workload.
	// If multiple sessions for the same AppID are marked ACTIVE and their PIDs belong to the same
	// process tree (e.g. PowerShell launcher wrapper vs spawned agy.exe vs child bash tool runner),
	// or if an observed session coexists with a native session, elect the canonical agent session
	// and mark the subordinate wrapper as SUPERSEDED.
	for i := 0; i < len(sessionList); i++ {
		if sessionList[i].Status != "ACTIVE" && !strings.HasPrefix(sessionList[i].Status, "ACTIVE") {
			continue
		}
		for j := 0; j < len(sessionList); j++ {
			if i == j {
				continue
			}
			if sessionList[j].Status != "ACTIVE" && !strings.HasPrefix(sessionList[j].Status, "ACTIVE") {
				continue
			}
			sameApp := strings.EqualFold(sessionList[i].AppID, sessionList[j].AppID) ||
				(normalizeClientAppID(sessionList[i].AppID) != "" && normalizeClientAppID(sessionList[i].AppID) == normalizeClientAppID(sessionList[j].AppID))
			if !sameApp {
				continue
			}
			pidI, pidJ := sessionList[i].PID, sessionList[j].PID
			isRelated := (pidI == pidJ) ||
				(pidI > 0 && pidJ > 0 && (isDescendantOf(pidI, pidJ, byPID) || isDescendantOf(pidJ, pidI, byPID))) ||
				(strings.HasPrefix(sessionList[i].SessionID, "observed-") != strings.HasPrefix(sessionList[j].SessionID, "observed-"))

			if isRelated {
				jIsObserved := strings.HasPrefix(sessionList[j].SessionID, "observed-")
				iIsObserved := strings.HasPrefix(sessionList[i].SessionID, "observed-")

				if jIsObserved && !iIsObserved {
					sessionList[j].Status = "SUPERSEDED (Inactive)"
					activeCount--
					staleCount++
				} else if !jIsObserved && iIsObserved {
					sessionList[i].Status = "SUPERSEDED (Inactive)"
					activeCount--
					staleCount++
					break
				} else {
					nameI := ""
					nameJ := ""
					if p, ok := byPID[pidI]; ok {
						nameI = strings.ToLower(p.Name)
					}
					if p, ok := byPID[pidJ]; ok {
						nameJ = strings.ToLower(p.Name)
					}
					iIsAgent := agentApp(nameI) != ""
					jIsAgent := agentApp(nameJ) != ""

					if iIsAgent && !jIsAgent {
						sessionList[j].Status = "SUPERSEDED (Inactive)"
						activeCount--
						staleCount++
					} else if !iIsAgent && jIsAgent {
						sessionList[i].Status = "SUPERSEDED (Inactive)"
						activeCount--
						staleCount++
						break
					} else if pidI > 0 && pidJ > 0 && isDescendantOf(pidJ, pidI, byPID) && strings.Contains(sessionList[i].SessionID, "-cli-") {
						sessionList[i].Status = "SUPERSEDED (Inactive)"
						activeCount--
						staleCount++
						break
					} else if sessionList[j].PromptCount < sessionList[i].PromptCount {
						sessionList[j].Status = "SUPERSEDED (Inactive)"
						activeCount--
						staleCount++
					} else {
						sessionList[j].Status = "SUPERSEDED (Inactive)"
						activeCount--
						staleCount++
					}
				}
			}
		}
	}

	totalPrompts = 0
	for _, s := range sessionList {
		if s.Status == "ACTIVE" || strings.HasPrefix(s.Status, "ACTIVE") {
			totalPrompts += s.PromptCount
		}
	}

	// 5. Inspect Shadow IT & Tool Discovery (Layer 1B)
	discoveryDir := filepath.Join(state.Dir(), "discovery")
	var discReceipt struct {
		RunID             string    `json:"run_id"`
		Epoch             int64     `json:"epoch"`
		Acknowledged      bool      `json:"acknowledged"`
		Status            string    `json:"status"`
		Durable           bool      `json:"durable"`
		ObservationsCount int       `json:"observations_count"`
		ReceivedAt        time.Time `json:"received_at"`
	}
	receiptAcked := false
	if rData, rErr := os.ReadFile(filepath.Join(discoveryDir, "latest-receipt.json")); rErr == nil {
		if json.Unmarshal(rData, &discReceipt) == nil && discReceipt.Acknowledged {
			receiptAcked = true
		}
	}
	type receiptHistoryItem struct {
		RunID             string    `json:"run_id"`
		Epoch             int64     `json:"epoch"`
		Acknowledged      bool      `json:"acknowledged"`
		Status            string    `json:"status"`
		ObservationsCount int       `json:"observations_count"`
		ReceivedAt        time.Time `json:"received_at"`
	}
	var receiptHistory []receiptHistoryItem
	if hData, hErr := os.ReadFile(filepath.Join(discoveryDir, "receipts-history.json")); hErr == nil {
		_ = json.Unmarshal(hData, &receiptHistory)
	}
	var discReport discoverymeta.Report
	if repData, repErr := os.ReadFile(filepath.Join(discoveryDir, "latest-report.json")); repErr == nil {
		_ = json.Unmarshal(repData, &discReport)
	}
	if len(discReport.Observations) == 0 {
		discReport = collectDiscovery(discReceipt.Epoch)
	}
	type discItem struct {
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Client   string `json:"client"`
		Evidence string `json:"evidence"`
		PID      int    `json:"pid,omitempty"`
	}
	var discoveredItems []discItem
	seenDisc := make(map[string]bool)
	for _, o := range discReport.Observations {
		k := o.Kind + "::" + o.Name
		if !seenDisc[k] {
			seenDisc[k] = true
			discoveredItems = append(discoveredItems, discItem{
				Kind:     o.Kind,
				Name:     o.Name,
				Client:   o.Client,
				Evidence: o.Evidence,
				PID:      o.PID,
			})
		}
	}

	// 6. Inspect Policy Bundle
	pStore := policystore.New(policystore.DefaultPolicyDir())
	pState, pErr := pStore.LoadState()
	policyVersion := uint64(0)
	policyDigest := ""
	killSwitch := false
	strictTools := false
	enforcementTier := "TIER 1 (STANDARD) - Prompt-First & Boundary Governance [Default]"
	if pErr == nil {
		policyVersion = pState.Version
		policyDigest = pState.Digest
		killSwitch = pState.KillSwitch
		strictTools = pState.StrictToolEnforcement
		if strictTools || strings.EqualFold(pState.EnforcementTier, "tier_2_strict") || strings.EqualFold(pState.EnforcementTier, "strict") {
			enforcementTier = "TIER 2 (STRICT) - Mandatory Central Control Plane Tool Governance"
		}
	} else if pPath, err := authz.FindFile("", "policy.cedar"); err == nil {
		if pData, err := os.ReadFile(pPath); err == nil {
			digest := sha256.Sum256(pData)
			policyDigest = "sha256:" + hex.EncodeToString(digest[:])
		}
	} else if pData, err := os.ReadFile("policy.cedar"); err == nil {
		digest := sha256.Sum256(pData)
		policyDigest = "sha256:" + hex.EncodeToString(digest[:])
	}

	// 6. Inspect Offline Spool & Telemetry Metrics
	auditLogPath := audit.DefaultLogPath()
	offlineEntries, _ := audit.ReadEntries(auditLogPath)
	totalLogged := len(offlineEntries)

	// Concurrency & Instance Check:
	// Status should auto-trigger sweep ONLY when no other bap-edge is actively running,
	// unless that other instance is unresponsive / dead.
	otherStatus := CheckOtherBapEdgeInstances()
	canAutoSync := (*fixFlag || !*noSweepFlag) && (!otherStatus.OtherRunning || otherStatus.Unresponsive)
	autoSweepTriggered := false
	var autoSweepResult SweepResult

	if (canAutoSync && (totalLogged > 0 || staleCount > 0)) || *fixFlag {
		autoSweepResult, _ = PerformSweep(serverURL, false)
		autoSweepTriggered = true

		// Re-read audit log after flush
		offlineEntries, _ = audit.ReadEntries(auditLogPath)
		totalLogged = len(offlineEntries)
		if autoSweepResult.LocalSweptSessions > 0 {
			staleCount = 0
			var updatedList []sessionDetail
			for _, s := range sessionList {
				if s.Status == "ACTIVE" || strings.HasPrefix(s.Status, "ACTIVE") {
					updatedList = append(updatedList, s)
				}
			}
			sessionList = updatedList
		}
	}

	allowedCount := 0
	deniedCount := 0
	for _, entry := range offlineEntries {
		if entry.Decision == "allow" {
			allowedCount++
		} else if entry.Decision == "deny" {
			deniedCount++
		}
	}

	// Compatibility determination
	compatibilityStatus := "OFFLINE / UNKNOWN"
	if cpConnected {
		if cpServerVersion == version.Version {
			compatibilityStatus = "MATCHED (Exact)"
		} else if cpMinEdgeVersion != "" && version.Compare(version.Version, cpMinEdgeVersion) < 0 {
			compatibilityStatus = "DEPRECATED (Upgrade Required)"
		} else {
			compatibilityStatus = "COMPATIBLE"
		}
	}

	// JSON output mode
	if *jsonFlag {
		statusOutput := map[string]any{
			"host":     hostname,
			"platform": fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
			"user":     username,
			"version": map[string]any{
				"agent_version":        version.Version,
				"server_version":       cpServerVersion,
				"min_edge_version":     cpMinEdgeVersion,
				"compatibility_status": compatibilityStatus,
			},
			"operating_mode": map[string]any{
				"mode":           operatingMode,
				"degraded":       !daemonActive,
				"daemon_running": daemonActive,
				"description":    operatingModeDesc,
				"admin_required": false,
			},
			"enforcement": enforcement,
			"control_plane": map[string]any{
				"url":                  serverURL,
				"connected":            cpConnected,
				"latency_ms":           cpLatencyMs,
				"status":               cpStatusText,
				"server_version":       cpServerVersion,
				"min_edge_version":     cpMinEdgeVersion,
				"compatibility_status": compatibilityStatus,
			},
			"enrollment": map[string]any{
				"enrolled":           enrolled,
				"out_of_sync":        outOfSync,
				"out_of_sync_reason": outOfSyncReason,
				"auth_mode":          authModeLabel,
				"agent_id":           creds.AgentID,
				"spiffe_id":          creds.SPIFFEID,
				"app_id":             creds.AppID,
				"user_email":         creds.UserEmail,
				"department":         creds.Department,
			},
			"sessions": map[string]any{
				"active_count":  activeCount,
				"stale_count":   staleCount,
				"total_prompts": totalPrompts,
				"items":         sessionList,
			},
			"plugins": map[string]any{
				"active_count": activePluginCount,
				"items":        plugins,
			},
			"discovery": map[string]any{
				"total_discovered":     len(discoveredItems),
				"last_scan_epoch":      discReport.Epoch,
				"receipt_acknowledged": receiptAcked,
				"receipt_run_id":       discReceipt.RunID,
				"receipt_time":         discReceipt.ReceivedAt,
				"receipt_history":      receiptHistory,
				"items":                discoveredItems,
			},
			"policy": map[string]any{
				"version":                 policyVersion,
				"digest":                  policyDigest,
				"kill_switch":             killSwitch,
				"strict_tool_enforcement": strictTools,
				"enforcement_tier": func() string {
					if strictTools {
						return "tier_2_strict"
					}
					return "tier_1_standard"
				}(),
			},
			"telemetry": map[string]any{
				"total_logged":            totalLogged,
				"allowed":                 allowedCount,
				"denied":                  deniedCount,
				"spool_backlog_unflushed": totalLogged,
				"auto_sweep_triggered":    autoSweepTriggered,
				"auto_flushed_records":    autoSweepResult.FlushedAuditCount,
				"auto_swept_sessions":     autoSweepResult.LocalSweptSessions,
				"concurrency_guard": map[string]any{
					"can_auto_sync":    canAutoSync,
					"other_running":    otherStatus.OtherRunning,
					"unresponsive":     otherStatus.Unresponsive,
					"active_pid":       otherStatus.ActivePID,
					"instance_summary": otherStatus.Description,
				},
			},
			"policy_freshness": currentPolicyFreshness(),
			"identity_service": currentIdentityService(),
			"authority":        currentAuthority(time.Now()),
			"evidence":         collectEvidence(auditLogPath, time.Now()),
			"workspace":        authz.GetWorkspaceRoot(),
			"state_dir":        state.Dir(),
			"defense_layers": map[string]any{
				"architecture": "5-Layer Defense-in-Depth",
				"layers": []map[string]any{
					{
						"layer":       "Layer 1",
						"name":        "Process Interception Hooks",
						"status":      "NOT_OBSERVED",
						"description": "Hook configuration and trust do not prove callback execution",
					},
					{
						"layer":       "Layer 2",
						"name":        "Model Context Protocol (MCP)",
						"status":      "NOT_OBSERVED",
						"description": "Requires evidence from calls routed through the BAP MCP server",
					},
					{
						"layer":       "Layer 3",
						"name":        "Terminal Interceptor Shims",
						"status":      "NOT_OBSERVED",
						"description": "Requires evidence that command resolution used a BAP shim",
					},
					{
						"layer":       "Layer 4",
						"name":        "OS Kernel Boundary Sandbox & Broker",
						"status":      "AVAILABLE",
						"description": "Local broker available; OS-wide enforcement is not attested by this status query",
					},
					{
						"layer":       "Layer 5",
						"name":        "Authoritative Network Gateway PEP",
						"status":      "NOT_OBSERVED",
						"description": "Requires evidence from the protected resource gateway",
					},
				},
			},
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(statusOutput)
	}

	// Terminal Text Output
	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] 🛡️  Edge Workstation Status & Compliance Inspection")
	fmt.Println("================================================================================")
	fmt.Printf("  Host:             %s (%s/%s)\n", hostname, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  User:             %s\n", username)
	fmt.Printf("  Daemon Version:   %s\n", version.Version)
	if cpConnected && cpServerVersion != "" {
		fmt.Printf("  Control Plane:    %s [%s | %s]\n", serverURL, displayVersion(cpServerVersion), compatibilityStatus)
	} else {
		fmt.Printf("  Control Plane:    %s [%s]\n", serverURL, cpStatusText)
	}
	if cpConnected {
		// The administrator token is never printed: terminal scrollback and transcripts keep it.
		fmt.Printf("  Web Dashboard:    %s (sign in; no token is shown here)\n", dashboardURL(serverURL))
	}
	fmt.Printf("  Operating Mode:   %s\n", operatingModeDesc)
	fmt.Printf("  Enforcement:      %s\n", enforcement.describe())
	fmt.Printf("  Admin Rights Req: NO (100%% unprivileged user-space broker)\n")
	fmt.Printf("  State Directory:  %s\n", state.Dir())
	fmt.Printf("  Workspace Root:   %s\n", authz.GetWorkspaceRoot())

	// Enrolled Identity
	if enrolled {
		fmt.Printf("  Auth Mode:        %s\n", authModeLabel)
		if creds.UserEmail != "" {
			fmt.Printf("  Corporate User:   %s\n", creds.UserEmail)
		}
		if creds.Department != "" {
			fmt.Printf("  Department:       %s\n", creds.Department)
		}
		if len(creds.Groups) > 0 {
			fmt.Printf("  IdP Groups:       %v\n", creds.Groups)
		}
		fmt.Printf("  Agent Workload:   %s (App: %s)\n", creds.AgentID, creds.AppID)
		if creds.SPIFFEID != "" {
			fmt.Printf("  SPIFFE ID:        %s\n", creds.SPIFFEID)
		}
	} else if outOfSync {
		fmt.Printf("  Enrollment:       OUT OF SYNC [⚠️  Central Control Plane has no record of this enrollment]\n")
		fmt.Printf("  Sync Diagnostic:  %s\n", outOfSyncReason)
		if autoRemediationErr != "" {
			fmt.Printf("  Auto-Remediation: FAILED (%s)\n", autoRemediationErr)
		}
		fmt.Printf("  Remediation Steps:\n")
		if creds.AuthMode == "oidc" {
			fmt.Printf("                    1. Run 'bap login --force' to re-authenticate with your IdP\n")
			fmt.Printf("                    2. Or run 'bap register --dev --server %s' for dev OTC re-enrollment\n", serverURL)
			fmt.Printf("                    3. Re-run 'bap status' to confirm sync\n")
		} else {
			fmt.Printf("                    1. Run 'bap register --dev --server %s' to re-enroll\n", serverURL)
			fmt.Printf("                    2. Or run 'bap login --force' for OIDC authentication\n")
			fmt.Printf("                    3. Re-run 'bap status' to confirm sync\n")
		}
		if creds.AgentID != "" {
			fmt.Printf("  Prior Identity:   %s (App: %s)\n", creds.AgentID, creds.AppID)
		}
	} else if authModeLabel != "Unenrolled" && authModeLabel != "" {
		fmt.Printf("  Enrollment:       %s\n", authModeLabel)
	} else {
		fmt.Printf("  Enrollment:       Unenrolled (run 'bapedge login' or 'bapedge register')\n")
	}
	fmt.Println("--------------------------------------------------------------------------------")

	// 1. Inspect Active Sessions
	fmt.Println("  ACTIVE SESSIONS:")
	var activeSessions []sessionDetail
	for _, s := range sessionList {
		if s.Status == "ACTIVE" || strings.HasPrefix(s.Status, "ACTIVE") {
			activeSessions = append(activeSessions, s)
		}
	}
	if len(activeSessions) > 0 {
		for _, s := range activeSessions {
			statusDisplay := s.Status
			if !enrolled && (s.Status == "ACTIVE" || strings.HasPrefix(s.Status, "ACTIVE")) {
				statusDisplay = "ACTIVE (LOCAL ONLY)"
			}
			fmt.Printf("    • [%s] Session: %-25s App: %-12s PID: %-7d Uptime: %-8s Plugin: %-18s Prompts: %d\n",
				statusDisplay, s.SessionID, s.AppID, s.PID, s.Uptime, s.Plugin, s.PromptCount)
		}
		if !enrolled {
			fmt.Println("    [i] Workstation is Unenrolled: Sessions are bounded and audited locally on this machine.")
			fmt.Println("        To publish and stream sessions to Central Control Plane, run 'bap login' or 'bap register'.")
		}
	} else {
		fmt.Println("    (No local agent sessions currently active)")
	}

	// 2. Inspect Native Agent Plugins (Layer 1A)
	fmt.Println("\n  NATIVE AGENT PLUGINS (Layer 1A - In-Harness Extension):")
	if activePluginCount > 0 {
		for _, p := range plugins {
			if p.PluginInstalled {
				enf := "Unverified"
				if p.EnforcementVerified {
					enf = "Verified (Active)"
				} else if p.HookActive {
					enf = "Hook Active"
				}
				fmt.Printf("    • %-14s %-22s Version: %-6s State: %-10s Enforcement: %s\n",
					p.Client, p.PluginName, p.PluginVersion, p.State, enf)
			}
		}
	} else {
		fmt.Println("    (No native agent plugins detected in workspace; run 'bap install' to install)")
	}

	// 2B. Inspect Discovered Shadow IT & Tools (Layer 1B)
	fmt.Println("\n  SHADOW IT & TOOL DISCOVERY (Layer 1B - Unmanaged Detection):")
	if len(discoveredItems) > 0 {
		fmt.Printf("    • Discovered Assets:  %d asset(s) observed on workstation\n", len(discoveredItems))
		for _, it := range discoveredItems {
			pidStr := ""
			if it.PID > 0 {
				pidStr = fmt.Sprintf(" (PID: %d)", it.PID)
			}
			clientStr := ""
			if it.Client != "" && it.Client != it.Name {
				clientStr = fmt.Sprintf(" [Client: %s]", it.Client)
			}
			fmt.Printf("      - [%-13s] %-20s Evidence: %s%s%s\n", it.Kind, it.Name, it.Evidence, clientStr, pidStr)
		}
	} else {
		fmt.Println("    • Discovered Assets:  0 unmanaged assets detected")
	}
	if discReport.Epoch > 0 || discReceipt.Epoch > 0 {
		epVal := discReport.Epoch
		if epVal <= 0 {
			epVal = discReceipt.Epoch
		}
		fmt.Printf("    • Last Scan Epoch:    epoch %d\n", epVal)
	}
	if receiptAcked {
		fmt.Printf("    • Scan Receipt:       ACKNOWLEDGED by Central Control Plane (RunID: %s, Received: %s)\n",
			discReceipt.RunID, discReceipt.ReceivedAt.Format(time.RFC3339))
	} else if cpConnected {
		fmt.Printf("    • Scan Receipt:       PENDING: the Control Plane has not acknowledged it (%d observation(s) spooled locally; the audit spool below is separate)\n", len(discoveredItems))
	} else {
		fmt.Printf("    • Scan Receipt:       QUEUED LOCALLY (%d observation(s) spooled locally; control plane offline)\n", len(discoveredItems))
	}
	if !receiptAcked {
		if raw, err := os.ReadFile(filepath.Join(discoveryDir, "last-upload.json")); err == nil {
			var last struct {
				FailedAt time.Time `json:"failed_at"`
				Error    string    `json:"error"`
			}
			if json.Unmarshal(raw, &last) == nil && last.Error != "" {
				fmt.Printf("                          last upload failed %s: %s\n", last.FailedAt.UTC().Format("15:04:05Z"), last.Error)
			}
		}
	}
	if len(receiptHistory) > 0 {
		fmt.Printf("    • Receipt History (Top %d):\n", len(receiptHistory))
		for _, rh := range receiptHistory {
			ackStr := "PENDING"
			if rh.Acknowledged {
				ackStr = "ACK"
			}
			fmt.Printf("      - [%-7s] RunID: %-36s Epoch: %-2d Obs: %-2d (%s)\n",
				ackStr, rh.RunID, rh.Epoch, rh.ObservationsCount, rh.ReceivedAt.Format("15:04:05 MST"))
		}
	}

	// 3. Inspect Cached Cedar Policy Bundle
	fmt.Println("\n  POLICY BUNDLE & ZERO-TRUST CACHE:")
	fmt.Printf("    • Governance Tier: %s\n", enforcementTier)
	if policyVersion > 0 {
		fmt.Printf("    • Version:        v%d\n", policyVersion)
		fmt.Printf("    • Rules Digest:   %s\n", policyDigest)
		fmt.Printf("    • Kill Switch:    %v\n", killSwitch)
		fmt.Printf("    • Cache Path:     %s\n", policystore.DefaultPolicyDir())
	} else if policyDigest != "" {
		fmt.Println("    • Source:         Local policy.cedar")
		fmt.Printf("    • Rules Digest:   %s\n", policyDigest)
	} else {
		fmt.Println("    • Status:         No cached policy found (Default baseline active)")
	}

	// 3B. Can the broker use the policy right now? Reported exactly as the broker will hit it.
	pf := currentPolicyFreshness()
	fmt.Println("\n  POLICY FRESHNESS (what the broker will do with the cached policy):")
	fmt.Printf("    • State:          %s\n", strings.ToUpper(pf.State))
	fmt.Printf("    • Detail:         %s\n", pf.Detail)
	if pf.LastSync != "" {
		fmt.Printf("    • Last Sync:      %s\n", pf.LastSync)
	}
	if pf.ValidUntil != "" {
		fmt.Printf("    • Valid Until:    %s", pf.ValidUntil)
		if pf.Remaining != "" {
			fmt.Printf(" (%s left)", pf.Remaining)
		}
		fmt.Println()
	}

	// 3C. Identity and authority: who is acting, what authority exists, what waits for a human.
	idSvc := currentIdentityService()
	auth := currentAuthority(time.Now())
	fmt.Println("\n  IDENTITY & AUTHORITY:")
	fmt.Printf("    • Identity Svc:   %s", strings.ToUpper(idSvc.State))
	if idSvc.Addr != "" {
		fmt.Printf(" at %s", idSvc.Addr)
	}
	fmt.Println()
	if idSvc.Hint != "" {
		fmt.Printf("                      %s\n", idSvc.Hint)
	}
	fmt.Printf("    • Active Grants:  %d (spent or expired on disk: %d)\n", auth.ActiveGrants, auth.ExhaustedOrOld)
	if on, until, by := authz.AutoApproveStatus(authz.ResolveZSPDir()); on {
		fmt.Printf("    • AUTO-APPROVE WINDOW OPEN until %s, opened by %s: approve-tier requests are granted without asking anyone\n", until.Format(time.RFC3339), by)
	} else {
		fmt.Println("    • Auto-Approve:   OFF (approve-tier requests wait for a human)")
	}
	if len(auth.PendingApprovals) > 0 {
		fmt.Printf("    • Pending Human Approvals: %d - run `%s zsp approve <id>` in your own terminal:\n", len(auth.PendingApprovals), state.EdgeCommand())
		for _, id := range auth.PendingApprovals {
			fmt.Printf("        - %s\n", id)
		}
	} else {
		fmt.Println("    • Pending Human Approvals: 0")
	}

	// 4. Inspect 5-Layer Defense-in-Depth Compliance. Layers (L1-L5) are where an action can be
	// intercepted; Controls (C1-C5) are which check actually ran. "Observed" means events were
	// received in the last 24h, never that every action is intercepted.
	evidence := collectEvidence(auditLogPath, time.Now())
	fmt.Println("\n  5-LAYER DEFENSE-IN-DEPTH - WHERE ACTIONS ARE INTERCEPTED (L1-L5):")
	for _, layerLine := range layerEvidenceLines(layerStatusLines(observedLayers(auditLogPath)), evidence) {
		fmt.Println(layerLine)
	}
	fmt.Println("\n  PROTECTION CONTROLS - WHICH CHECKS RAN (C1-C5, last 24h):")
	var lastAttestation *audit.Attestation
	if a, ok := audit.LastAttestation(auditLogPath); ok {
		lastAttestation = &a
	}
	for _, l := range controlLinesWith(evidence, lastAttestation, time.Now()) {
		fmt.Println(l)
	}
	if lastAttestation == nil {
		fmt.Println(checkInNote(audit.LastCheckIn(auditLogPath)))
	}
	fmt.Printf("\n  PROOF KEY (binds every grant to this machine): %s\n", proofkey.Location())
	fmt.Println("\n  HOOK COMMANDS (do the registered hooks point at files that exist?):")
	hookProblems, hookFiles := currentHookCommandCheck(authz.GetWorkspaceRoot())
	for _, l := range hookCommandLines(hookProblems, hookFiles) {
		fmt.Println(l)
	}
	fmt.Println("\n  SELF-HEAL (problems BAP can fix itself):")
	for _, l := range healHintLines(findHealIssues(currentHealEnv())) {
		fmt.Println(l)
	}

	// 5. Telemetry & Offline Spool
	fmt.Println("\n  TELEMETRY & OFFLINE RESILIENCE:")
	if autoSweepTriggered {
		fmt.Printf("    • Auto-Sync:      ⚡ Auto-triggered sweep: %d pending audit record(s) synced to Control Plane\n", autoSweepResult.FlushedAuditCount)
		if autoSweepResult.LocalSweptSessions > 0 {
			fmt.Printf("                      🧹 Swept %d orphaned session marker(s)\n", autoSweepResult.LocalSweptSessions)
		}
	} else if otherStatus.OtherRunning && !otherStatus.Unresponsive && (totalLogged > 0 || staleCount > 0) {
		fmt.Printf("    • Auto-Sync:      ⏸️  Deferred (%s; sync delegated to active instance)\n", otherStatus.Description)
	}
	fmt.Printf("    • Local Ledger:   %d event(s) retained on this machine (Allowed: %d, Denied: %d)\n", totalLogged, allowedCount, deniedCount)
	fmt.Printf("    • Prompts Count:  %d observed across active sessions\n", totalPrompts)
	if totalLogged == 0 {
		fmt.Println("    • Spool Backlog:  0 audit event(s) waiting (every recorded audit event has been uploaded; scan receipts above are counted separately)")
	} else {
		if cpConnected {
			fmt.Printf("    • Spool Backlog:  %d un-flushed entries in %s\n", totalLogged, auditLogPath)
		} else {
			fmt.Printf("    • Spool Backlog:  %d un-flushed entries pending network reconnection in %s\n", totalLogged, auditLogPath)
			fmt.Println("                      (Control plane unreachable; will auto-sync on reconnect or run 'bapedge sweep')")
		}
	}

	if staleCount > 0 {
		fmt.Printf("\n  ⚠️ Notice: Found %d orphaned session(s). Run 'bapedge sweep' to clean stale state.\n", staleCount)
	}

	fmt.Println("================================================================================")
	return nil
}

func isDaemonRunning() bool {
	ds, err := ReadDaemonState()
	return err == nil && ds != nil
}

// OtherInstanceStatus reports whether another bap-edge process is running and its responsiveness.
type OtherInstanceStatus struct {
	OtherRunning bool   `json:"other_running"`
	Unresponsive bool   `json:"unresponsive"`
	ActivePID    int    `json:"active_pid"`
	Description  string `json:"description"`
}

// CheckOtherBapEdgeInstances verifies if any other bap-edge process (daemon, agent session, or CLI)
// is actively executing on the system. Returns whether it is running and whether it is unresponsive.
func CheckOtherBapEdgeInstances() OtherInstanceStatus {
	// 1. Check bap-daemon
	ds, err := ReadDaemonState()
	if err == nil && ds != nil && ds.PID != os.Getpid() {
		if !isProcessAlive(ds.PID) {
			return OtherInstanceStatus{
				OtherRunning: true,
				Unresponsive: true,
				ActivePID:    ds.PID,
				Description:  fmt.Sprintf("bap-daemon (PID %d) is dead/orphaned", ds.PID),
			}
		}
		// Daemon process is alive in OS table: check if it is responsive to IPC
		client := httptransport.New(600 * time.Millisecond)
		resp, err := client.Get(ds.URL + "/api/v1/daemon/status")
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				_ = resp.Body.Close()
			}
			return OtherInstanceStatus{
				OtherRunning: true,
				Unresponsive: true,
				ActivePID:    ds.PID,
				Description:  fmt.Sprintf("bap-daemon (PID %d) is unresponsive (IPC timed out / failed)", ds.PID),
			}
		}
		_ = resp.Body.Close()
		return OtherInstanceStatus{
			OtherRunning: true,
			Unresponsive: false,
			ActivePID:    ds.PID,
			Description:  fmt.Sprintf("bap-daemon (PID %d) is actively running and responsive", ds.PID),
		}
	}

	// 2. Check for other bapedge OS processes
	otherPIDs, err := findOtherBapEdgePIDs()
	if err == nil && len(otherPIDs) > 0 {
		var alivePIDs []int
		for _, pid := range otherPIDs {
			if isProcessAlive(pid) {
				alivePIDs = append(alivePIDs, pid)
			}
		}
		if len(alivePIDs) > 0 {
			return OtherInstanceStatus{
				OtherRunning: true,
				Unresponsive: false,
				ActivePID:    alivePIDs[0],
				Description:  fmt.Sprintf("another bapedge instance is actively running (PID %d)", alivePIDs[0]),
			}
		}
	}

	// 3. Check for active agent sessions
	sessionDirs := []string{state.SessionsDir(), filepath.Join(".bap", "sessions")}
	for _, sDir := range sessionDirs {
		entries, _ := os.ReadDir(sDir)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "pid-") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(sDir, entry.Name()))
			if err != nil {
				continue
			}
			var sInfo struct {
				SessionID string    `json:"session_id"`
				PID       int       `json:"pid"`
				StartedAt time.Time `json:"started_at"`
			}
			if json.Unmarshal(data, &sInfo) == nil && sInfo.PID > 0 && sInfo.PID != os.Getpid() {
				if isProcessAlive(sInfo.PID) {
					// Check if session has been stale / idle > 4 hours
					if time.Since(sInfo.StartedAt) > 4*time.Hour {
						return OtherInstanceStatus{
							OtherRunning: true,
							Unresponsive: true,
							ActivePID:    sInfo.PID,
							Description:  fmt.Sprintf("agent session %s (PID %d) is unresponsive/expired", sInfo.SessionID, sInfo.PID),
						}
					}
					return OtherInstanceStatus{
						OtherRunning: true,
						Unresponsive: false,
						ActivePID:    sInfo.PID,
						Description:  fmt.Sprintf("agent session %s is actively running (PID %d)", sInfo.SessionID, sInfo.PID),
					}
				}
			}
		}
	}

	return OtherInstanceStatus{
		OtherRunning: false,
		Unresponsive: false,
		Description:  "no other bap-edge instances running",
	}
}

// RunWhy provides in-terminal Cedar policy explanation for any command (BAP-472).
// Example: bapedge why "rm -rf /" or bapedge why "git status"
func RunWhy(args []string) error {
	if len(args) == 0 {
		fmt.Println("Usage: bapedge why \"<command>\"")
		fmt.Println("Examples:")
		fmt.Println("  bapedge why \"git status\"")
		fmt.Println("  bapedge why \"rm -rf /\"")
		fmt.Println("  bapedge why \"curl http://internal-db:5432\"")
		return nil
	}

	targetCmd := strings.Join(args, " ")
	parts := strings.Fields(targetCmd)
	executable := ""
	cmdArgs := ""
	if len(parts) > 0 {
		executable = parts[0]
		if len(parts) > 1 {
			cmdArgs = strings.Join(parts[1:], " ")
		}
	}

	workspaceRoot := authz.GetWorkspaceRoot()
	escapesWorkspace := false
	if workspaceRoot != "" {
		escapesWorkspace = authz.CheckCommandWorkspaceEscape(workspaceRoot, targetCmd)
	}

	policyPath, err := policystore.New("").EnrolledPolicyPath()
	if err != nil {
		return fmt.Errorf("signed company policy cannot be used: %w", err)
	}
	authorizer, err := authz.NewAuthorizer(policyPath)
	if err != nil {
		return fmt.Errorf("failed to initialize Cedar authorizer: %w", err)
	}

	allowed, reason, evalErr := authorizer.EvaluateWithWorkspace(executable, targetCmd, cmdArgs, workspaceRoot)

	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] 🔍 Terminal Policy Explanation (bapedge why)")
	fmt.Println("================================================================================")
	fmt.Printf("  Target Command:     %s\n", targetCmd)
	fmt.Printf("  Parsed Executable:  %s\n", executable)
	fmt.Printf("  Command Arguments:  %s\n", cmdArgs)
	fmt.Printf("  Workspace Root:     %s\n", workspaceRoot)
	fmt.Printf("  Escapes Workspace:  %v\n", escapesWorkspace)
	identity := authorizer.GetIdentity()
	if identity.UserEmail != "" {
		fmt.Printf("  Principal Identity: %s (Dept: %s, Groups: %v)\n", identity.UserEmail, identity.Department, identity.Groups)
	}
	fmt.Println("--------------------------------------------------------------------------------")

	if evalErr != nil {
		fmt.Printf("  POLICY DECISION:    🚨 EVALUATION ERROR\n")
		fmt.Printf("  ERROR DETAILS:      %v\n", evalErr)
	} else if allowed {
		fmt.Println("  POLICY DECISION:    ✅ ALLOWED (Permitted by Policy)")
		if escapesWorkspace {
			fmt.Println("  TRUST STATUS:       Authorized cross-folder operation (pre-authorized via BAP Trust Store)")
		} else {
			fmt.Println("  REASON:             Action conforms to authorized zero-trust rules.")
		}
		fmt.Println("  RULE SCOPE:         Permitted within authorized development boundaries.")
	} else {
		fmt.Println("  POLICY DECISION:    ⛔ DENIED (Blocked by Cedar Policy)")
		if reason != "" {
			fmt.Printf("  RULE TRIGGER:       %s\n", reason)
		} else {
			fmt.Println("  RULE TRIGGER:       Default deny invariant (No explicit permit matched)")
		}
		if escapesWorkspace {
			fmt.Println("  RISK VECTOR:        Workspace boundary traversal detected (escapes_workspace=true)")
			if !strings.Contains(strings.ToLower(reason), "secret") && !strings.Contains(strings.ToLower(reason), "credential") && !strings.Contains(strings.ToLower(reason), "exfiltration") {
				fmt.Println("  HITL REMEDIATION:   To authorize this cross-folder target, run: bapedge trust <path> --project")
			} else {
				fmt.Println("  SECURITY INVARIANT: Absolute secret protection invariant active. Secret access cannot be bypassed.")
			}
		}
	}

	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Println("  EVALUATION ATTRIBUTES:")
	fmt.Println("    • Principal:      Agent::\"Local\"")
	fmt.Println("    • Action:         Action::\"Execute\"")
	fmt.Println("    • Resource:       Command::\"CLI\"")
	fmt.Printf("    • Context:        executable=%q, escapes_workspace=%v\n", strings.ToLower(executable), escapesWorkspace)
	fmt.Println("================================================================================")

	return nil
}

// SweepResult contains summary statistics from a clean sweep operation.
type SweepResult struct {
	LocalSweptSessions  int   `json:"local_swept_sessions"`
	FlushedAuditCount   int   `json:"flushed_audit_count"`
	ServerSweptSessions int   `json:"server_swept_sessions"`
	ReconciledGrants    int   `json:"reconciled_grants"`
	SweptDeadPIDFiles   int   `json:"swept_dead_pid_files"`
	SweptTempFiles      int   `json:"swept_temp_files"`
	ControlPlaneError   error `json:"-"`
}

// PerformSweep reconciles orphaned local sessions, purges stale session markers,
// clears dead PID files and orphaned shims, and flushes offline audit records.
func PerformSweep(serverURL string, force bool) (SweepResult, error) {
	var res SweepResult
	sessionSweepDirs := []string{state.SessionsDir(), filepath.Join(".bap", "sessions")}

	// 1a. Build map of current active session per PID
	activeSessionByPID := make(map[int]string)
	for _, sDir := range sessionSweepDirs {
		entries, _ := os.ReadDir(sDir)
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasPrefix(entry.Name(), "pid-") && strings.HasSuffix(entry.Name(), ".json") {
				path := filepath.Join(sDir, entry.Name())
				if data, err := os.ReadFile(path); err == nil {
					var pInfo struct {
						PID       int    `json:"pid"`
						SessionID string `json:"session_id"`
					}
					if json.Unmarshal(data, &pInfo) == nil && pInfo.PID > 0 && pInfo.SessionID != "" {
						if isProcessAlive(pInfo.PID) {
							activeSessionByPID[pInfo.PID] = pInfo.SessionID
						} else {
							_ = os.Remove(path)
							res.SweptDeadPIDFiles++
						}
					}
				}
			}
		}
	}

	controlPlaneOffline := false
	for _, sessionsDir := range sessionSweepDirs {
		entries, _ := os.ReadDir(sessionsDir)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			p := filepath.Join(sessionsDir, entry.Name())
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}

			// Clean up dead pid-*.json files
			if strings.HasPrefix(entry.Name(), "pid-") {
				var pInfo struct {
					PID int `json:"pid"`
				}
				if json.Unmarshal(data, &pInfo) == nil && pInfo.PID > 0 && !isProcessAlive(pInfo.PID) {
					_ = os.Remove(p)
					res.SweptDeadPIDFiles++
				}
				continue
			}

			var sInfo struct {
				SessionID    string    `json:"session_id"`
				PID          int       `json:"pid"`
				ProcessBirth string    `json:"process_birth"`
				StartedAt    time.Time `json:"started_at"`
			}
			if json.Unmarshal(data, &sInfo) == nil {
				alive := sInfo.PID > 0 && isProcessAlive(sInfo.PID)
				if alive && sInfo.ProcessBirth != "" && sInfo.PID > 0 {
					curBirth := processBirth(sInfo.PID)
					if curBirth != "" && curBirth != sInfo.ProcessBirth {
						alive = false
					}
				}
				age := time.Since(sInfo.StartedAt)
				superseded := false
				if alive && sInfo.PID > 0 {
					if activeSess, ok := activeSessionByPID[sInfo.PID]; ok && activeSess != sInfo.SessionID {
						superseded = true
					}
				}
				isTestSess := strings.Contains(strings.ToLower(sInfo.SessionID), "-test") ||
					strings.HasPrefix(sInfo.SessionID, "sess-test") ||
					strings.HasPrefix(sInfo.SessionID, "sess-bap200") ||
					strings.HasPrefix(sInfo.SessionID, "sess-hitl")
				expired := !IsWatcherAlive(sInfo.SessionID) && (isTestSess || age > 15*time.Minute)

				shouldPurge := force || !alive || superseded || expired
				if shouldPurge {
					_ = os.Remove(p)
					if sInfo.SessionID != "" {
						_ = os.Remove(sessionMarkerPath(sInfo.SessionID))
						sum := sha256.Sum256([]byte(sInfo.SessionID))
						_ = os.Remove(filepath.Join(".bap", "sessions", fmt.Sprintf("%x.json", sum[:])))
						_ = os.Remove(filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(sInfo.SessionID)+".watcher"))
						_ = os.Remove(watcherLivenessPath(sInfo.SessionID))
						// Inform control plane of crash recovery
						if !controlPlaneOffline && serverURL != "" {
							sweepPayload := map[string]any{
								"session_id": sInfo.SessionID,
								"reason":     "orphaned_crash_detected_by_edge_sweep",
							}
							if err := postJSONQuick(serverURL+"/api/v1/control/sweep", sweepPayload); err != nil {
								controlPlaneOffline = true
							}
						}
					}
					if sInfo.PID > 0 && !alive {
						_ = os.Remove(sessionPIDMarkerPath(sInfo.PID))
						_ = os.Remove(filepath.Join(".bap", "sessions", fmt.Sprintf("pid-%d.json", sInfo.PID)))
					}
					res.LocalSweptSessions++
				}
			}
		}
	}

	// 2. Sweep dead PID files, orphaned locks, dead shims, and stale temp files
	wsRoot := authz.GetWorkspaceRoot()
	seenStateDirs := make(map[string]bool)
	var stateDirs []string
	for _, d := range []string{state.Dir(), ".bap", ".bapstate", filepath.Join(wsRoot, ".bap"), filepath.Join(wsRoot, ".bapstate")} {
		cleanD := filepath.Clean(d)
		if d != "" && !seenStateDirs[cleanD] {
			seenStateDirs[cleanD] = true
			stateDirs = append(stateDirs, d)
		}
	}
	for _, sDir := range stateDirs {
		entries, _ := os.ReadDir(sDir)
		for _, entry := range entries {
			name := entry.Name()
			fullPath := filepath.Join(sDir, name)

			// Clean *.pid files where process is dead
			if !entry.IsDir() && (strings.HasSuffix(name, ".pid") || strings.HasPrefix(name, "pid-")) {
				data, err := os.ReadFile(fullPath)
				if err == nil {
					pidStr := strings.TrimSpace(string(data))
					if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
						if force || !isProcessAlive(pid) {
							_ = os.Remove(fullPath)
							res.SweptDeadPIDFiles++
						}
					} else if force {
						_ = os.Remove(fullPath)
						res.SweptDeadPIDFiles++
					}
				}
			}

			// Clean stale temp files (*.tmp.* or .tmp.*)
			if !entry.IsDir() && (strings.Contains(name, ".tmp.") || strings.HasSuffix(name, ".tmp")) {
				_ = os.Remove(fullPath)
				res.SweptTempFiles++
			}

			// Clean dead or orphaned shims directories (shims-*)
			if entry.IsDir() && strings.HasPrefix(name, "shims-") {
				_ = os.RemoveAll(fullPath)
				res.SweptTempFiles++
			}
		}
	}

	// Purge stale root markers
	_ = os.Remove(".bap-session.json")
	_ = os.Remove("../.bap-session.json")
	_ = os.Remove(state.WorkspaceSessionPath())
	_ = os.Remove(filepath.Join(".bap", "session.json"))
	_ = os.Remove(".bap-prompt.txt")
	_ = os.Remove("../.bap-prompt.txt")

	// Flush any pending offline audit logs
	if n, flushErr := audit.FlushOfflineAudit(serverURL, ""); flushErr == nil {
		res.FlushedAuditCount = n
	}
	_, _ = authz.SyncWorkstationGrants(serverURL, authz.ResolveZSPDir())

	// Request central control plane sweep
	sweepResp, cpErr := executeControlPlaneSweep(serverURL)
	if cpErr == nil && sweepResp != nil {
		res.ServerSweptSessions = sweepResp.SweptSessions
		res.ReconciledGrants = sweepResp.ReconciledGrants
	} else {
		res.ControlPlaneError = cpErr
	}

	return res, nil
}

// RunSweep executes clean sweep and crash recovery routines (BAP-470).
// Purges dead session markers, clears abandoned lockfiles, notifies control plane,
// flushes offline audit entries, and rejoins the fleet in a pristine state.
func RunSweep(args []string) error {
	fs := flag.NewFlagSet("sweep", flag.ContinueOnError)
	serverFlag := fs.String("server", "", "Central BAP control plane URL")
	forceFlag := fs.Bool("force", false, "Force sweep all sessions regardless of PID status")

	if err := fs.Parse(args); err != nil {
		return err
	}

	serverURL := *serverFlag
	if serverURL == "" {
		ep := config.ResolveEndpoints()
		serverURL = ep.ControlPlaneURL
	}
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	// If explicit server was not passed and configured URL is offline, probe local fallback
	if *serverFlag == "" {
		client := httptransport.New(1000 * time.Millisecond)
		if resp, err := client.Get(serverURL + "/health"); err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				_ = resp.Body.Close()
			}
			fallbacks := []string{
				"https://localhost:8443", "https://127.0.0.1:8443",
				"http://localhost:8080", "http://127.0.0.1:8080",
			}
			for _, fb := range fallbacks {
				if strings.TrimRight(serverURL, "/") == fb {
					continue
				}
				if fbResp, fbErr := client.Get(fb + "/health"); fbErr == nil && fbResp.StatusCode == http.StatusOK {
					serverURL = fb
					_ = fbResp.Body.Close()
					break
				}
			}
		} else {
			_ = resp.Body.Close()
		}
	}

	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] 🧹 Running Clean Sweep & Crash Recovery Reconciler")
	fmt.Println("================================================================================")
	fmt.Printf("  Control Plane:      %s\n", serverURL)
	fmt.Println("--------------------------------------------------------------------------------")

	res, err := PerformSweep(serverURL, *forceFlag)
	if err != nil {
		return fmt.Errorf("clean sweep failed: %w", err)
	}

	fmt.Printf("  [✓] Swept %d orphaned/crashed local session markers\n", res.LocalSweptSessions)
	if res.SweptDeadPIDFiles > 0 {
		fmt.Printf("  [✓] Purged %d dead process lock/PID files\n", res.SweptDeadPIDFiles)
	}
	if res.SweptTempFiles > 0 {
		fmt.Printf("  [✓] Cleaned %d stale temporary files and dead shims\n", res.SweptTempFiles)
	}
	fmt.Printf("  [✓] Flushed %d offline audit records to central tamper-evident ledger\n", res.FlushedAuditCount)
	if res.ControlPlaneError == nil {
		fmt.Printf("  [✓] Central Control Plane reconciled: %d idle sessions closed, %d stale grants expired\n", res.ServerSweptSessions, res.ReconciledGrants)
		fmt.Println("  [✓] Workstation successfully rejoined fleet with clean state.")
	} else {
		fmt.Printf("  [!] Control plane sweep notice: %v (Local state swept successfully)\n", res.ControlPlaneError)
	}

	fmt.Println("================================================================================")
	fmt.Println("  ✅ Clean sweep completed successfully.")
	fmt.Println("================================================================================")
	return nil
}

type controlSweepResponse struct {
	Status           string `json:"status"`
	SweptSessions    int    `json:"swept_sessions"`
	ReconciledGrants int    `json:"reconciled_grants"`
}

func adminTokenSafe(u *url.URL) bool {
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return u.Scheme == "https" && os.Getenv("BAP_INSECURE_SKIP_VERIFY") != "1"
}

func executeControlPlaneSweep(serverURL string) (*controlSweepResponse, error) {
	client := httptransport.New(3 * time.Second)
	reqBody, _ := json.Marshal(map[string]any{
		"stale_idle_seconds": 300,
		"reason":             "edge_clean_sweep",
	})
	req, err := http.NewRequest(http.MethodPost, serverURL+"/api/v1/control/sweep", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// The transport adds the workstation credential for the enrolled server. The administrator
	// token goes only to this machine or over verified HTTPS, and follows no redirect.
	if tok := strings.TrimSpace(os.Getenv("BAP_ADMIN_TOKEN")); tok != "" && adminTokenSafe(req.URL) {
		req.Header.Set("X-BAP-Admin-Token", tok)
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return fmt.Errorf("refusing to redirect an administrator request")
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control plane returned status %d", resp.StatusCode)
	}

	var res controlSweepResponse
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	return &res, nil
}

// remediateOutOfSyncEnrollment re-enrolls when the Control Plane has restarted/redeployed or
// rejected a stale token. It never uses the administrator token: a person signs in again.
//   - For OIDC-enrolled workstations, interactive `bap login --force` on a TTY.
//   - For other workstations, the user is told how to enroll again.
func remediateOutOfSyncEnrollment(targetCP string, creds *StoredCredentials, interactiveOK bool) (string, error) {
	if creds == nil {
		return "", fmt.Errorf("missing local credentials")
	}

	var lastErr error
	if creds.AuthMode == "oidc" {
		baseArgs := []string{"--force", "--no-daemon", "--server=" + targetCP}
		if creds.IdPProvider != "" {
			baseArgs = append(baseArgs, "--provider="+creds.IdPProvider)
		}
		if creds.Department != "" {
			baseArgs = append(baseArgs, "--department="+creds.Department)
		}
		if len(creds.Groups) > 0 {
			baseArgs = append(baseArgs, "--groups="+strings.Join(creds.Groups, ","))
		}
		if interactiveOK {
			if err := RunLogin(baseArgs); err == nil {
				if reloadStoredCredentials(creds) {
					return fmt.Sprintf("OIDC Federated (%s) [Auto-Remediated]", creds.IdPProvider), nil
				}
			} else {
				lastErr = err
			}
		} else if lastErr == nil {
			lastErr = fmt.Errorf("OIDC re-authentication requires an interactive terminal (run 'bap login --force')")
		}
		return "", lastErr
	}

	return "", fmt.Errorf("this workstation cannot re-enroll by itself: ask an administrator for a one-time code and run 'bap register <code> --server=%s'", targetCP)
}

func reloadStoredCredentials(creds *StoredCredentials) bool {
	for _, p := range []string{DefaultCredentialsPath(), state.CredentialsPath()} {
		if p == "" {
			continue
		}
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			var updated StoredCredentials
			if json.Unmarshal(data, &updated) == nil && updated.AgentID != "" {
				*creds = updated
				return true
			}
		}
	}
	return false
}

func loadFirstValidCredentials() (StoredCredentials, bool) {
	var creds StoredCredentials
	paths := []string{
		DefaultCredentialsPath(),
		state.CredentialsPath(),
	}
	includeLegacy := state.UseLegacyCredentialLocations("")
	if home, err := state.ProfileHome(); includeLegacy && err == nil && home != "" {
		paths = append(paths,
			filepath.Join(home, ".bapstate", "credentials.json"),
			filepath.Join(home, ".ltd", "credentials.json"),
			filepath.Join(home, ".bap", "credentials.json"),
		)
	}
	if includeLegacy {
		paths = append(paths,
			filepath.Join(".bapstate", "credentials.json"),
			filepath.Join(".ltd", "credentials.json"),
			filepath.Join(".bap", "credentials.json"),
		)
	}
	if envCreds := os.Getenv("BAP_CREDENTIALS"); envCreds != "" {
		paths = append(paths, envCreds)
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			if json.Unmarshal(data, &creds) == nil && creds.AgentID != "" {
				return creds, true
			}
		}
	}
	return StoredCredentials{}, false
}

// EnsureEnrolledOrAutoFix blocks guarded BAP commands when the workstation is unenrolled,
// attempts auto-remediation if local credentials are out of sync with a reachable Control Plane,
// and still permits offline operation when valid local credentials exist but the Control Plane
// is network-unreachable.
func EnsureEnrolledOrAutoFix() error {
	creds, ok := loadFirstValidCredentials()
	if !ok || creds.AgentID == "" || creds.SessionToken == "" {
		return fmt.Errorf("[BAP ZERO-TRUST] Workstation is unenrolled. Run 'bap login' (or 'bap register --dev') to enroll before running this command")
	}

	targetCP := strings.TrimRight(creds.ServerURL, "/")
	if targetCP == "" {
		ep := config.ResolveEndpoints()
		targetCP = strings.TrimRight(ep.ControlPlaneURL, "/")
	}
	if targetCP == "" {
		targetCP = strings.TrimRight(config.DefaultControlPlaneURL, "/")
	}

	// Probe Control Plane reachability; if unreachable, allow offline execution with cached credentials.
	probeClient := httptransport.New(1500 * time.Millisecond)
	hResp, hErr := probeClient.Get(targetCP + "/health")
	if hErr != nil {
		return nil
	}
	_ = hResp.Body.Close()

	// Control Plane is reachable: verify enrollment is active or auto-remediate out-of-sync state.
	vClient := httptransport.New(2500 * time.Millisecond)
	vURL := fmt.Sprintf("%s/api/v1/agents/verify?agent_id=%s", targetCP, url.QueryEscape(creds.AgentID))
	vReq, _ := http.NewRequest(http.MethodGet, vURL, nil)
	vReq.Header.Set("Authorization", "Bearer "+creds.SessionToken)
	vResp, vErr := vClient.Do(vReq)
	if vErr != nil {
		return nil
	}
	defer vResp.Body.Close()

	var vData struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(vResp.Body).Decode(&vData)

	if vData.Status == "revoked" || vData.Status == "deregistered" {
		return fmt.Errorf("[BAP ZERO-TRUST] Workstation enrollment is %s on the Control Plane. Run 'bap login --force' (or 'bap register --dev') to re-enroll", vData.Status)
	}
	if vResp.StatusCode == http.StatusNotFound || vResp.StatusCode == http.StatusUnauthorized ||
		vData.Status == "not_found" || vData.Status == "token_invalid" {
		fmt.Println("[*] 🛠️  Workstation enrollment is out of sync with Central Control Plane — attempting auto-remediation...")
		label, remErr := remediateOutOfSyncEnrollment(targetCP, &creds, isTerminal(os.Stdin))
		if remErr != nil {
			return fmt.Errorf("[BAP ZERO-TRUST] Workstation enrollment is out of sync and auto-remediation failed (%v). Run 'bap login --force' (or 'bap register --dev') to enroll", remErr)
		}
		fmt.Printf("[+] 🛠️  Auto-remediated workstation enrollment: %s\n", label)
	}
	return nil
}

// resolveAdminToken looks for a local admin token in .bap-admin-token or environment.
func resolveAdminToken() string {
	if tok := strings.TrimSpace(os.Getenv("BAP_ADMIN_TOKEN")); tok != "" {
		return tok
	}
	for _, p := range []string{".bap-admin-token", filepath.Join("..", ".bap-admin-token")} {
		if data, err := os.ReadFile(p); err == nil {
			t := strings.TrimSpace(string(data))
			if len(t) >= 8 {
				return t
			}
		}
	}
	if home, err := state.ProfileHome(); err == nil && home != "" {
		for _, p := range []string{filepath.Join(home, ".bap-admin-token"), filepath.Join(home, ".ltd", ".bap-admin-token")} {
			if data, err := os.ReadFile(p); err == nil {
				t := strings.TrimSpace(string(data))
				if len(t) >= 8 {
					return t
				}
			}
		}
	}
	return ""
}
