package cmd

import (
	"bap-edge/internal/trustdomain"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/config"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/state"
)

const sessionWatcherFreshness = 15 * time.Second

// resolveStoredSessionToken retrieves the enrolled workstation credential token
// for authenticating agent sessions, heartbeats, and telemetry to the Control Plane.
func resolveStoredSessionToken() string {
	if tok := os.Getenv("BAP_SESSION_TOKEN"); tok != "" {
		return tok
	}
	if creds, ok := loadFirstValidCredentials(); ok && creds.SessionToken != "" {
		return creds.SessionToken
	}
	// Fallback check in standard paths directly for any valid token
	paths := []string{
		DefaultCredentialsPath(),
		state.CredentialsPath(),
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths,
			filepath.Join(home, ".bapstate", "credentials.json"),
			filepath.Join(home, ".ltd", "credentials.json"),
			filepath.Join(home, ".bap", "credentials.json"),
		)
	}
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			var c struct {
				SessionToken string `json:"session_token"`
			}
			if json.Unmarshal(data, &c) == nil && c.SessionToken != "" {
				return c.SessionToken
			}
		}
	}
	return ""
}

// IsWatcherAlive checks if the detached background watcher for this session is actively pulsing.
func IsWatcherAlive(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	fi, err := os.Stat(watcherLivenessPath(sessionID))
	return err == nil && time.Since(fi.ModTime()) < sessionWatcherFreshness
}

// IsSessionActive checks if the session is currently known and active locally.
func IsSessionActive(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	if IsWatcherAlive(sessionID) {
		return true
	}
	// Check session marker in state.SessionsDir()
	p := sessionMarkerPath(sessionID)
	if _, err := os.Stat(p); err == nil {
		return true
	}
	// Check workspace fallback
	if data, err := os.ReadFile(state.WorkspaceSessionPath()); err == nil {
		var sInfo struct {
			SessionID string `json:"session_id"`
		}
		if json.Unmarshal(data, &sInfo) == nil && strings.EqualFold(sInfo.SessionID, sessionID) {
			return true
		}
	}
	return false
}

// findActiveNativeSession searches local session state for an existing active, live native session
// matching the given appID (e.g. "antigravity") and process hierarchy.
func findActiveNativeSession(appID string, ppid int) string {
	normApp := normalizeClientAppID(appID)
	sessionDirs := []string{state.SessionsDir(), filepath.Join(".bap", "sessions")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		sessionDirs = append(sessionDirs,
			filepath.Join(home, "bin", ".bapstate", "sessions"),
			filepath.Join(home, ".bapstate", "sessions"),
		)
	}

	procs, _ := listAgentProcesses()
	byPID := make(map[int]agentProcess, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	// 1. First check if any active session is an exact PID match or in the ancestor/descendant tree
	for _, dir := range sessionDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), "pid-") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			var sInfo struct {
				SessionID string    `json:"session_id"`
				PID       int       `json:"pid"`
				AppID     string    `json:"app_id"`
				StartedAt time.Time `json:"started_at"`
			}
			if json.Unmarshal(data, &sInfo) == nil && sInfo.SessionID != "" {
				if strings.HasPrefix(sInfo.SessionID, "observed-") {
					continue
				}
				if normApp != "" && normalizeClientAppID(sInfo.AppID) != normApp && !strings.EqualFold(sInfo.AppID, appID) {
					continue
				}
				if !isProcessAlive(sInfo.PID) {
					continue
				}
				if ppid > 0 && sInfo.PID > 0 {
					if sInfo.PID == ppid || sInfo.PID == os.Getpid() || isDescendantOf(ppid, sInfo.PID, byPID) || isDescendantOf(sInfo.PID, ppid, byPID) {
						return sInfo.SessionID
					}
				}
			}
		}
	}

	// 2. Check workspace session fallback file
	for _, cand := range []string{state.WorkspaceSessionPath(), filepath.Join(".bap", "session.json")} {
		if data, err := os.ReadFile(cand); err == nil {
			var sInfo struct {
				SessionID string `json:"session_id"`
				PID       int    `json:"pid"`
				AppID     string `json:"app_id"`
			}
			if json.Unmarshal(data, &sInfo) == nil && sInfo.SessionID != "" {
				if normApp == "" || normalizeClientAppID(sInfo.AppID) == normApp || strings.EqualFold(sInfo.AppID, appID) {
					if ppid > 0 && sInfo.PID > 0 {
						if sInfo.PID == ppid || sInfo.PID == os.Getpid() || isDescendantOf(ppid, sInfo.PID, byPID) || isDescendantOf(sInfo.PID, ppid, byPID) {
							return sInfo.SessionID
						}
					} else if isProcessAlive(sInfo.PID) || IsWatcherAlive(sInfo.SessionID) {
						return sInfo.SessionID
					}
				}
			}
		}
	}

	return ""
}

// EnsureSessionStarted registers the session with the Central Control Plane if not already active.
// It links the session to workstation enrollment, mints/derives the Session SVID,
// writes local session markers, and spawns the background heartbeat monitor.
func EnsureSessionStarted(sessionID, appID string, clientPID int, initialPrompt string) error {
	normAppID := normalizeClientAppID(appID)
	if normAppID == "" {
		normAppID = "claude-code"
	}

	if clientPID <= 0 {
		clientPID = os.Getppid()
	}

	if sessionID == "" {
		if existing := findActiveNativeSession(normAppID, clientPID); existing != "" {
			sessionID = existing
		} else {
			sessionID = fmt.Sprintf("sess-%s-%d", normAppID, clientPID)
		}
	}

	// 1. If watcher is alive or session is already active locally, it's already running cleanly
	if IsWatcherAlive(sessionID) || IsSessionActive(sessionID) {
		return nil
	}

	// 2. Check local revocation / kill-switch
	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}
	for _, cand := range []string{".bap-revoked", "../.bap-revoked"} {
		if data, err := os.ReadFile(cand); err == nil {
			var info struct {
				SessionID string `json:"session_id"`
				UserID    string `json:"user_id"`
				Reason    string `json:"reason"`
			}
			if json.Unmarshal(data, &info) == nil {
				if info.SessionID != "" {
					if sessionID != "" && strings.EqualFold(info.SessionID, sessionID) {
						return fmt.Errorf("Session startup BLOCKED: session %s is revoked", sessionID)
					}
					continue
				}
				if info.UserID == "" || strings.EqualFold(info.UserID, username) {
					reason := info.Reason
					if reason == "" {
						reason = "User access has been revoked by enterprise security policy"
					}
					return fmt.Errorf("Session startup BLOCKED: %s", reason)
				}
			}
		}
	}

	if isSessionRevokedInState(sessionID) {
		return fmt.Errorf("Session startup BLOCKED: session %s is revoked by enterprise policy", sessionID)
	}

	if isWorkstationFrozenInState() {
		return fmt.Errorf("Session startup BLOCKED: Workstation is frozen (quarantined) by administrator. No new agent sessions may start.")
	}

	// 3. Resolve Control Plane Endpoint
	ep := config.ResolveEndpoints()
	serverURL := ep.ControlPlaneURL
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	// 4. Resolve Identity & Workstation SVID Anchor from enrolled credentials
	var credEmail string
	var credSPIFFE string
	var instanceID string
	if creds, ok := loadFirstValidCredentials(); ok {
		credEmail = creds.UserEmail
		credSPIFFE = creds.SPIFFEID
		instanceID = creds.InstanceID
	} else if data, err := os.ReadFile(DefaultCredentialsPath()); err == nil {
		var c StoredCredentials
		if json.Unmarshal(data, &c) == nil {
			credEmail = c.UserEmail
			credSPIFFE = c.SPIFFEID
			instanceID = c.InstanceID
		}
	}
	if credEmail == "" {
		_, credEmail, _ = resolveLocalIdentity()
	}
	if instanceID == "" {
		instanceID = resolveDefaultInstanceID("")
	}
	// Remember whether the stored credentials carried an identity before the fallback below
	// fills it in; the 401 handling needs to tell "unenrolled" from "credentials rejected".
	hadEnrolledIdentity := credSPIFFE != ""
	if credSPIFFE == "" {
		credSPIFFE = fmt.Sprintf("spiffe://%s/workstation/%s", trustdomain.Domain(), instanceID)
	}

	sessionSVID := fmt.Sprintf("spiffe://%s/workstation/%s/session/%s", trustdomain.Domain(), instanceID, sessionID)
	hostname, _ := os.Hostname()

	hooksDisabled := false
	if envVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_HOOKS"))); envVal == "false" || envVal == "off" || envVal == "0" {
		hooksDisabled = true
	} else if disVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_DISABLE_HOOKS"))); disVal == "1" || disVal == "true" {
		hooksDisabled = true
	} else if modeVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_MODE"))); modeVal == "disabled" || modeVal == "off" {
		hooksDisabled = true
	}
	repLayer := "plugin"
	if isShowcaseDiagnosticContext() {
		repLayer = "diagnostic_fixture"
	}
	if hooksDisabled {
		repLayer = "unmonitored"
	}

	// 5. Pre-flight registration with Central Control Plane
	hPID := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%d", sessionID, normAppID, clientPID, time.Now().UnixNano())))
	principalID := fmt.Sprintf("urn:bap:principal:agent:%s-%s", normAppID, hex.EncodeToString(hPID[:4]))
	principalSVID := fmt.Sprintf("spiffe://%s/principal/%s", trustdomain.Domain(), principalID)

	startPayload := map[string]any{
		"session_id":            sessionID,
		"app_id":                normAppID,
		"instance_id":           instanceID,
		"resource_id":           instanceID,
		"user_id":               username,
		"hostname":              hostname,
		"client_pid":            clientPID,
		"user_prompt":           initialPrompt,
		"session_svid":          sessionSVID,
		"workstation_spiffe_id": credSPIFFE,
		"spiffe_id":             credSPIFFE,
		"principal_id":          principalID,
		"principal_svid":        principalSVID,
		"reporting_layer":       repLayer,
		"hooks_disabled":        hooksDisabled,
	}
	if credEmail != "" && credEmail != "NA" {
		startPayload["user_email"] = credEmail
	}

	body, _ := json.Marshal(startPayload)
	queued, queueErr := queueSessionReport(serverURL+"/api/v1/sessions/start", startPayload)
	if queueErr != nil {
		fmt.Fprintf(os.Stderr, "BAP reporting: durable startup outbox unavailable: %v\n", queueErr)
	}
	client := httptransport.New(800 * time.Millisecond)
	req, reqErr := http.NewRequest("POST", serverURL+"/api/v1/sessions/start", bytes.NewReader(body))
	var resp *http.Response
	var err error
	if reqErr == nil {
		req.Header.Set("Content-Type", "application/json")
		if tok := resolveStoredSessionToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err = client.Do(req)
	} else {
		resp, err = client.Post(serverURL+"/api/v1/sessions/start", "application/json", bytes.NewReader(body))
	}
	if err == nil && resp != nil {
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			removeDeliveredSessionReport(queued)
		}
		if resp.StatusCode == http.StatusForbidden {
			var errResp struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			reason := errResp.Error
			if reason == "" {
				reason = "User access has been revoked by enterprise security administrator"
			}
			writeLocalRevoked(sessionID, reason)
			return fmt.Errorf("Session startup BLOCKED: %s", reason)
		} else if resp.StatusCode == http.StatusUnauthorized {
			// credSPIFFE is back-filled above, so testing it here could never be true and the
			// notice never printed. Use what the stored credentials actually held.
			if !hadEnrolledIdentity {
				fmt.Fprintf(os.Stderr, "[i] Central Control Plane: Workstation is Unenrolled (HTTP 401). Session will be governed locally.\n    Run 'bap login' to stream sessions to %s\n", serverURL)
			} else {
				fmt.Fprintf(os.Stderr, "[i] Central Control Plane rejected this workstation's credentials (HTTP 401). Session %s is governed locally and will not appear centrally.\n    Run 'bap login' to re-enroll against %s\n", sessionID, serverURL)
			}
		} else if resp.StatusCode >= 300 {
			fmt.Fprintf(os.Stderr, "[i] Central Control Plane answered HTTP %d to session registration at %s. Session %s is governed locally until registration succeeds.\n", resp.StatusCode, serverURL, sessionID)
		}
	} else if err != nil {
		// Unreachable or slow (the request has a short timeout). Previously this was silent,
		// so a session could look started locally while the remote never heard of it.
		fmt.Fprintf(os.Stderr, "[i] Central Control Plane unreachable at %s (%v). Session %s is governed locally and may not appear centrally.\n", serverURL, err, sessionID)
	}

	// 6. Persist local session markers
	writeSessionMarker(sessionID, serverURL, normAppID, username, hostname, initialPrompt, clientPID, instanceID)

	// For Antigravity sessions, start continuous transcript prompt tailing
	if normAppID == "antigravity" {
		startAntigravityPromptTail(sessionID, serverURL)
	}

	// 7. Spawn detached background watcher (heartbeat monitor) if not in test env
	if !isTestEnv() && !IsWatcherAlive(sessionID) {
		exe, err := os.Executable()
		if err != nil {
			exe = "bapedge.exe"
		}
		cmdArgs := []string{
			"watch",
			fmt.Sprintf("--pid=%d", clientPID),
			fmt.Sprintf("--server=%s", serverURL),
			fmt.Sprintf("--session-id=%s", sessionID),
			fmt.Sprintf("--app-id=%s", normAppID),
			fmt.Sprintf("--instance-id=%s", instanceID),
		}
		detachedCmd := exec.Command(exe, cmdArgs...)
		detachedCmd.SysProcAttr = getSysProcAttrDetached()
		_ = detachedCmd.Start()
	}

	return nil
}

// EnsureSessionEnded gracefully notifies Control Plane that the agent session ended,
// terminates the heartbeat watcher, and removes local markers.
func EnsureSessionEnded(sessionID, reason string) error {
	if sessionID == "" {
		return nil
	}
	ep := config.ResolveEndpoints()
	serverURL := ep.ControlPlaneURL
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	endPayload := map[string]any{
		"session_id": sessionID,
		"reason":     reason,
	}
	_ = postJSONQuick(serverURL+"/api/v1/sessions/end", endPayload)
	cleanupSessionMarker(sessionID, 0)
	_ = os.Remove(watcherLivenessPath(sessionID))
	return nil
}

// SubmitUserPrompt forwards an intercepted prompt to the Control Plane for intent & risk analysis.
func SubmitUserPrompt(sessionID, appID, prompt string) error {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	ep := config.ResolveEndpoints()
	serverURL := ep.ControlPlaneURL
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}
	serverURL = strings.TrimRight(serverURL, "/")

	normAppID := normalizeClientAppID(appID)
	h := sha256.Sum256([]byte(prompt))
	promptHash := hex.EncodeToString(h[:])

	primaryIntent := "FEATURE_ENHANCEMENT"
	low := strings.ToLower(prompt)
	if strings.Contains(low, "bug") || strings.Contains(low, "fix") || strings.Contains(low, "error") || strings.Contains(low, "fail") {
		primaryIntent = "BUG_FIX"
	} else if strings.Contains(low, "test") || strings.Contains(low, "quality") || strings.Contains(low, "verify") {
		primaryIntent = "TEST_VERIFICATION"
	} else if strings.Contains(low, "doc") || strings.Contains(low, "readme") || strings.Contains(low, "guide") {
		primaryIntent = "DOCUMENTATION"
	} else if strings.Contains(low, "security") || strings.Contains(low, "vuln") || strings.Contains(low, "audit") {
		primaryIntent = "SECURITY_REMEDIATION"
	}

	promptPayload := map[string]any{
		"event_id":               audit.GenerateEventID(),
		"turn_id":                os.Getenv("BAP_TURN_ID"),
		"session_id":             sessionID,
		"app_id":                 normAppID,
		"user_prompt":            prompt,
		"producer":               "native-plugin-hook",
		"prompt_hash":            promptHash,
		"prompt_capture_enabled": true,
		"intent": map[string]any{
			"primary":            primaryIntent,
			"confidence":         0.92,
			"source":             "claude-user-prompt-submit",
			"classifier_version": "v1.0",
			"prompt_hash":        promptHash,
			"prompt_captured":    true,
		},
	}
	if promptPayload["turn_id"] == "" {
		promptPayload["turn_id"] = promptPayload["event_id"]
	}
	incrementSessionMarkerPromptCount(sessionID, prompt)
	return postJSONQuick(serverURL+"/api/v1/sessions/prompt", promptPayload)
}

func incrementSessionMarkerPromptCount(sessionID, prompt string) {
	if sessionID == "" {
		return
	}
	p := sessionMarkerPath(sessionID)
	data, err := os.ReadFile(p)
	if err == nil {
		var marker map[string]any
		if json.Unmarshal(data, &marker) == nil {
			if strings.TrimSpace(prompt) != "" {
				marker["user_prompt"] = prompt
			}
			curCount := 0
			if v, ok := marker["prompt_count"].(float64); ok {
				curCount = int(v)
			}
			marker["prompt_count"] = curCount + 1
			if out, err := json.MarshalIndent(marker, "", "  "); err == nil {
				_ = os.WriteFile(p, out, 0600)
			}
		}
	}
}

// Helper extraction functions
func extractClientPID(payload map[string]any) int {
	if v, ok := payload["client_pid"].(float64); ok && v > 0 {
		return int(v)
	}
	if v, ok := payload["client_pid"].(int); ok && v > 0 {
		return v
	}
	if v, ok := payload["pid"].(float64); ok && v > 0 {
		return int(v)
	}
	if v, ok := payload["pid"].(int); ok && v > 0 {
		return v
	}
	return os.Getppid()
}

func extractPrompt(payload map[string]any) string {
	for _, key := range []string{"prompt", "user_prompt", "initial_prompt", "message"} {
		if v, ok := payload[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func isAgentSource(source string) bool {
	norm := strings.ToLower(strings.TrimSpace(source))
	return norm == "claude-code" || norm == "claude" ||
		norm == "copilot" || norm == "github-copilot" ||
		norm == "antigravity" || norm == "agy" ||
		norm == "opencode" || norm == "open-code" ||
		norm == "codex" || norm == "openai-codex" ||
		norm == "cursor" || norm == "gemini"
}

func isWorkstationFrozenInState() bool {
	var data []byte
	for _, cand := range []string{filepath.Join(".bap", "policy-state.json"), "policy-state.json", filepath.Join("..", ".bap", "policy-state.json"), filepath.Join("..", "policy-state.json")} {
		if d, e := os.ReadFile(cand); e == nil {
			data = d
			break
		}
	}
	if len(data) == 0 {
		return false
	}
	var st struct {
		Frozen bool `json:"frozen"`
	}
	if json.Unmarshal(data, &st) == nil && st.Frozen {
		return true
	}
	return false
}
