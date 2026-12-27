package cmd

import (
	"bap-edge/internal/httptransport"
	"bap-edge/internal/spiffeid"
	"bap-edge/internal/trustdomain"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/config"
	"bap-edge/internal/fim"
	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
	"bap-edge/pkg/version"
)

var isSpoolFlushRunning atomic.Bool

func sanitizeInstanceID(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('-')
		}
	}
	res := strings.Trim(sb.String(), "-")
	if res == "" {
		return "workstation"
	}
	return res
}

func resolveDefaultInstanceID(customID string) string {
	if customID != "" {
		return customID
	}
	if envID := strings.TrimSpace(os.Getenv("BAP_INSTANCE_ID")); envID != "" {
		return envID
	}
	if data, err := os.ReadFile(DefaultCredentialsPath()); err == nil {
		var creds StoredCredentials
		if json.Unmarshal(data, &creds) == nil && creds.InstanceID != "" {
			return creds.InstanceID
		}
	}
	h, _ := os.Hostname()
	if h != "" {
		return strings.ToLower(sanitizeInstanceID(h))
	}
	return "local-workstation"
}

// RunSessionStart executes a zero-trust pre-flight check and starts the session.
// If the user or session is revoked, prints an alert and exits with code 2.
// If authorized, persists .bap-session.json and spawns the background watcher.
func RunSessionStart(args []string) error {
	fs := flag.NewFlagSet("session-start", flag.ContinueOnError)
	serverFlag := fs.String("server", "", "Central control plane URL")
	sessionFlag := fs.String("session-id", "", "Session ID to watch and govern")
	appFlag := fs.String("app-id", "claude-code", "Governed workload identifier")
	instanceFlag := fs.String("instance-id", "", "Agent instance ID (default: enrolled identity or host-derived)")
	pidFlag := fs.Int("pid", 0, "Target process ID to watch (default: parent PID)")
	promptFlag := fs.String("prompt", "", "Initial user prompt")
	hooksDisabledFlag := fs.Bool("hooks-disabled", false, "Start session in unmonitored mode with hooks disabled")

	if err := fs.Parse(args); err != nil {
		return err
	}

	hooksDisabled := *hooksDisabledFlag
	if !hooksDisabled {
		if envVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_HOOKS"))); envVal == "false" || envVal == "off" || envVal == "0" {
			hooksDisabled = true
		} else if disVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_DISABLE_HOOKS"))); disVal == "1" || disVal == "true" {
			hooksDisabled = true
		} else if modeVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_MODE"))); modeVal == "disabled" || modeVal == "off" {
			hooksDisabled = true
		}
	}
	if hooksDisabled && !version.DevOverridesAllowed() {
		fmt.Fprintf(os.Stderr, "[BAP ZERO-TRUST SECURITY WARNING] Dev-override and hook bypass flags ('--hooks-disabled', 'BAP_HOOKS=false') are disabled in Enterprise Production builds. Full governance remains active.\n")
		hooksDisabled = false
	}

	watchPID := *pidFlag
	if watchPID <= 0 {
		watchPID = os.Getppid()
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

	sessionID := *sessionFlag
	if sessionID == "" {
		sessionID = os.Getenv("BAP_SESSION_ID")
	}
	if sessionID == "" {
		sessionID = fmt.Sprintf("sess-%s-%d", *appFlag, watchPID)
	}

	// Purge dead session markers from previous crashed/killed sessions
	cleanupStaleSessionMarkers()

	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}
	hostname, _ := os.Hostname()

	initialPrompt := *promptFlag
	if initialPrompt == "" {
		initialPrompt = strings.TrimSpace(os.Getenv("BAP_USER_PROMPT"))
	}

	// 1. Check local .bap-revoked file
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
						fmt.Fprintf(os.Stderr, "\n===============================================================================\n")
						fmt.Fprintf(os.Stderr, "  [BAP ZERO-TRUST] 🚨 SESSION STARTUP BLOCKED\n")
						fmt.Fprintf(os.Stderr, "  Session '%s' is REVOKED.\n", sessionID)
						fmt.Fprintf(os.Stderr, "===============================================================================\n\n")
						os.Exit(2)
					}
					continue
				}
				if info.UserID == "" || strings.EqualFold(info.UserID, username) {
					reason := info.Reason
					if reason == "" {
						reason = "User access has been revoked by administrator"
					}
					fmt.Fprintf(os.Stderr, "\n===============================================================================\n")
					fmt.Fprintf(os.Stderr, "  [BAP ZERO-TRUST] 🚨 SESSION STARTUP BLOCKED\n")
					fmt.Fprintf(os.Stderr, "  User '%s' access has been REVOKED by administrator.\n", username)
					fmt.Fprintf(os.Stderr, "  Reason: %s\n", reason)
					fmt.Fprintf(os.Stderr, "  All new Claude Code sessions are denied until access is restored.\n")
					fmt.Fprintf(os.Stderr, "===============================================================================\n\n")
					os.Exit(2)
				}
			}
		}
	}

	instanceID := resolveDefaultInstanceID(*instanceFlag)

	var credEmail string
	var credSPIFFE string
	if data, err := os.ReadFile(DefaultCredentialsPath()); err == nil {
		var creds StoredCredentials
		if json.Unmarshal(data, &creds) == nil {
			credEmail = creds.UserEmail
			credSPIFFE = creds.SPIFFEID
		}
	}
	if credEmail == "" {
		_, credEmail, _ = resolveLocalIdentity()
	}

	sessionSVID := spiffeid.WorkstationSession(trustdomain.Domain(), instanceID, sessionID)

	reportingLayer := "plugin"
	if hooksDisabled {
		reportingLayer = "unmonitored"
	}

	// 2. Pre-flight check with Central Control Plane
	startPayload := map[string]any{
		"session_id":      sessionID,
		"app_id":          *appFlag,
		"instance_id":     instanceID,
		"resource_id":     instanceID,
		"user_id":         username,
		"hostname":        hostname,
		"client_pid":      watchPID,
		"user_prompt":     initialPrompt,
		"session_svid":    sessionSVID,
		"reporting_layer": reportingLayer,
		"hooks_disabled":  hooksDisabled,
	}
	if credEmail != "" && credEmail != "NA" {
		startPayload["user_email"] = credEmail
	}
	if credSPIFFE != "" && credSPIFFE != "NA" {
		startPayload["workstation_spiffe_id"] = credSPIFFE
		startPayload["spiffe_id"] = credSPIFFE
	}
	body, _ := json.Marshal(startPayload)
	client := httptransport.New(3 * time.Second)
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
		if resp.StatusCode == http.StatusForbidden {
			var errResp struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			reason := errResp.Error
			if reason == "" {
				reason = "User access has been revoked by administrator"
			}
			writeLocalRevoked(sessionID, reason)
			fmt.Fprintf(os.Stderr, "\n===============================================================================\n")
			fmt.Fprintf(os.Stderr, "  [BAP ZERO-TRUST] 🚨 SESSION STARTUP BLOCKED\n")
			fmt.Fprintf(os.Stderr, "  User '%s' access has been REVOKED by administrator.\n", username)
			fmt.Fprintf(os.Stderr, "  Reason: %s\n", reason)
			fmt.Fprintf(os.Stderr, "  All new Claude Code sessions are denied until access is restored.\n")
			fmt.Fprintf(os.Stderr, "===============================================================================\n\n")
			os.Exit(2)
		} else if resp.StatusCode == http.StatusUnauthorized {
			if credSPIFFE == "" {
				fmt.Fprintf(os.Stderr, "[i] Central Control Plane: Workstation is Unenrolled (HTTP 401). Session will be governed locally.\n    Run 'bap login' to stream sessions to %s\n", serverURL)
			}
		}
	}

	// 3. Persist workspace session marker with PID
	writeSessionMarker(sessionID, serverURL, *appFlag, username, hostname, initialPrompt, watchPID, instanceID)

	// 4. Start continuous background heartbeat watcher
	if !isTestEnv() {
		exe, err := os.Executable()
		if err != nil {
			exe = "bapedge.exe"
		}
		cmdArgs := []string{
			"watch",
			fmt.Sprintf("--pid=%d", watchPID),
			fmt.Sprintf("--server=%s", serverURL),
			fmt.Sprintf("--session-id=%s", sessionID),
			fmt.Sprintf("--app-id=%s", *appFlag),
			fmt.Sprintf("--instance-id=%s", instanceID),
		}
		detachedCmd := exec.Command(exe, cmdArgs...)
		detachedCmd.SysProcAttr = getSysProcAttrDetached()
		_ = detachedCmd.Start()
	}

	return nil
}

// RunSessionEnd gracefully closes a session on the control plane and removes local session markers.
func RunSessionEnd(args []string) error {
	fs := flag.NewFlagSet("session-end", flag.ContinueOnError)
	serverFlag := fs.String("server", "", "Central control plane URL")
	sessionFlag := fs.String("session-id", "", "Session ID to end")
	reasonFlag := fs.String("reason", "Claude Code closed gracefully", "Exit reason")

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

	sessionID := *sessionFlag
	if sessionID == "" {
		sessionID = os.Getenv("BAP_SESSION_ID")
	}
	if sessionID == "" {
		for _, loc := range []string{".bap-session.json", "../.bap-session.json"} {
			if data, err := os.ReadFile(loc); err == nil {
				var sInfo struct {
					SessionID string `json:"session_id"`
				}
				if json.Unmarshal(data, &sInfo) == nil && sInfo.SessionID != "" {
					sessionID = sInfo.SessionID
					break
				}
			}
		}
	}

	if sessionID != "" {
		endPayload := map[string]any{
			"session_id": sessionID,
			"reason":     *reasonFlag,
		}
		_ = postJSONQuick(serverURL+"/api/v1/sessions/end", endPayload)
	}

	forgetSessionApprovals(sessionID)
	cleanupSessionMarker(sessionID, 0)
	_ = os.Remove(".bap-prompt.txt")
	_ = os.Remove("../.bap-prompt.txt")
	return nil
}

// RunWatch starts a process watcher thread / background monitor for an agent session.
func RunWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	pidFlag := fs.Int("pid", 0, "Target process ID to watch (default: parent PID)")
	serverFlag := fs.String("server", "", "Central control plane URL")
	sessionFlag := fs.String("session-id", "", "Session ID to watch and govern")
	appFlag := fs.String("app-id", "claude-code", "Governed workload identifier")
	instanceFlag := fs.String("instance-id", "", "Agent instance ID")
	detachFlag := fs.Bool("detach", false, "Spawn background detached process and exit immediately")

	if err := fs.Parse(args); err != nil {
		return err
	}

	watchPID := *pidFlag
	if watchPID <= 0 {
		watchPID = os.Getppid()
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

	sessionID := *sessionFlag
	if sessionID == "" {
		sessionID = os.Getenv("BAP_SESSION_ID")
	}
	if sessionID == "" {
		for _, loc := range []string{".bap-session.json", "../.bap-session.json"} {
			if data, err := os.ReadFile(loc); err == nil {
				var sInfo struct {
					SessionID string `json:"session_id"`
				}
				if json.Unmarshal(data, &sInfo) == nil && sInfo.SessionID != "" {
					sessionID = sInfo.SessionID
					break
				}
			}
		}
	}
	if sessionID == "" {
		sessionID = fmt.Sprintf("sess-%s-%d", *appFlag, watchPID)
	}

	instanceID := resolveDefaultInstanceID(*instanceFlag)

	if *detachFlag {
		exe, err := os.Executable()
		if err != nil {
			exe = "bapedge.exe"
		}
		cmdArgs := []string{
			"watch",
			fmt.Sprintf("--pid=%d", watchPID),
			fmt.Sprintf("--server=%s", serverURL),
			fmt.Sprintf("--session-id=%s", sessionID),
			fmt.Sprintf("--app-id=%s", *appFlag),
			fmt.Sprintf("--instance-id=%s", instanceID),
		}
		detachedCmd := exec.Command(exe, cmdArgs...)
		detachedCmd.SysProcAttr = getSysProcAttrDetached()
		if err := detachedCmd.Start(); err != nil {
			return fmt.Errorf("failed to start detached watcher: %w", err)
		}
		return nil
	}

	runWatchLoop(watchPID, serverURL, sessionID, *appFlag, instanceID)
	return nil
}

// bapUserDir is the per-user state directory shared with the Claude hook (cchook), so
// hook and watcher agree on paths regardless of the workspace cwd.
func bapUserDir() string {
	if state.PortableRoot() != "" {
		return state.Dir()
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".bap")
	}
	return ".bap"
}

// watcherLivenessPath is touched on every heartbeat tick; the hook treats a fresh mtime as
// "a watcher is alive for this session". Must match cchook/interceptor.go.
func watcherLivenessPath(sessionID string) string {
	return filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(sessionID)+".watcher")
}

// promptSpoolDir holds prompt telemetry the hook could not deliver. Must match cchook.
func promptSpoolDir() string {
	return filepath.Join(bapUserDir(), "spool", "prompts")
}

func touchWatcherLiveness(path string, watchPID int) {
	if _, err := os.Stat(path); err != nil {
		_ = os.MkdirAll(filepath.Dir(path), 0700)
		data, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "watch_pid": watchPID, "started_at": time.Now().UTC()})
		_ = os.WriteFile(path, data, 0600)
		return
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now)
}

// flushPromptSpool replays durable prompt/lifecycle envelopes. An empty session
// selects all pending sessions, including workloads that ended while offline.
// Only successful delivery removes a record; age, malformed data or a refusal
// never establish delivery and therefore never justify deleting evidence.
func flushPromptSpool(serverURL, sessionID string) {
	if !isSpoolFlushRunning.CompareAndSwap(false, true) {
		return
	}
	defer isSpoolFlushRunning.Store(false)
	dir := promptSpoolDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	client := httptransport.New(3 * time.Second)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var env struct {
			SessionID string          `json:"session_id"`
			Body      json.RawMessage `json:"body"`
			ServerURL string          `json:"server_url"`
			Endpoint  string          `json:"endpoint"`
		}
		if json.Unmarshal(data, &env) != nil || len(env.Body) == 0 {
			continue
		}
		var identity struct {
			SessionID string `json:"session_id"`
		}
		if env.SessionID == "" || json.Unmarshal(env.Body, &identity) != nil || identity.SessionID != env.SessionID {
			continue
		}
		if sessionID != "" && env.SessionID != sessionID {
			continue
		}
		if env.ServerURL != "" && strings.TrimRight(env.ServerURL, "/") != strings.TrimRight(serverURL, "/") {
			continue
		}
		endpoint := env.Endpoint
		if endpoint == "" {
			endpoint = "/api/v1/sessions/prompt"
		}
		if !sessionReportingPath(endpoint) {
			continue
		}
		req, reqErr := http.NewRequest("POST", strings.TrimRight(serverURL, "/")+endpoint, bytes.NewReader(env.Body))
		var resp *http.Response
		if reqErr == nil {
			req.Header.Set("Content-Type", "application/json")
			if tok := resolveStoredSessionToken(); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			resp, err = client.Do(req)
		} else {
			resp, err = client.Post(strings.TrimRight(serverURL, "/")+endpoint, "application/json", bytes.NewReader(env.Body))
		}
		if err != nil {
			return
		}
		status := resp.StatusCode
		resp.Body.Close()
		switch {
		case status >= 200 && status < 300:
			_ = os.Remove(p)
		case status == http.StatusNotFound || status == http.StatusUnauthorized:
			// Enrollment/recovery or credential renewal can happen later. Retain.
		case status >= 500:
			return
		default:
			// Keep refusals for identity/policy reconciliation. Other sessions
			// still get their delivery attempt during this pass.
		}
	}
}

func sessionMarkerPath(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return filepath.Join(state.SessionsDir(), fmt.Sprintf("%x.json", sum[:]))
}

func sessionPIDMarkerPath(pid int) string {
	return filepath.Join(state.SessionsDir(), fmt.Sprintf("pid-%d.json", pid))
}

func writeSessionMarker(sessionID, serverURL, appID, username, hostname, initialPrompt string, watchPID int, instanceIDOpt ...string) {
	instID := ""
	if len(instanceIDOpt) > 0 {
		instID = instanceIDOpt[0]
	}
	promptCount := 0
	if strings.TrimSpace(initialPrompt) != "" {
		promptCount = 1
	}
	hooksDisabled := false
	if envVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_HOOKS"))); envVal == "false" || envVal == "off" || envVal == "0" {
		hooksDisabled = true
	} else if disVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_DISABLE_HOOKS"))); disVal == "1" || disVal == "true" {
		hooksDisabled = true
	} else if modeVal := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_MODE"))); modeVal == "disabled" || modeVal == "off" {
		hooksDisabled = true
	}
	reportingLayer := "plugin"
	if hooksDisabled {
		reportingLayer = "unmonitored"
	}
	marker := map[string]any{
		"process_birth":   processBirth(watchPID),
		"session_id":      sessionID,
		"instance_id":     instID,
		"server_url":      serverURL,
		"pid":             watchPID,
		"app_id":          appID,
		"user":            username,
		"hostname":        hostname,
		"user_prompt":     initialPrompt,
		"prompt_count":    promptCount,
		"reporting_layer": reportingLayer,
		"hooks_disabled":  hooksDisabled,
		"started_at":      time.Now().UTC(),
	}
	if data, err := json.MarshalIndent(marker, "", "  "); err == nil {
		// 1. Write per-session isolated marker
		p := sessionMarkerPath(sessionID)
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, data, 0600)

		// 2. Write per-PID marker (only for actual agent hosts, never shared terminal hosts)
		if watchPID > 0 && !isTerminalHostAppID(appID) {
			_ = os.WriteFile(sessionPIDMarkerPath(watchPID), data, 0600)
		}

		// 3. Write workspace session fallback inside .bapstate/ and legacy .bap/
		_ = os.WriteFile(state.WorkspaceSessionPath(), data, 0600)
		_ = os.WriteFile(filepath.Join(".bap", "session.json"), data, 0600)
		// Clean up any stray root marker
		_ = os.Remove(".bap-session.json")
	}
}

func cleanupSessionMarker(sessionID string, watchPID int) {
	if sessionID != "" {
		_ = os.Remove(sessionMarkerPath(sessionID))
		sum := sha256.Sum256([]byte(sessionID))
		hashName := fmt.Sprintf("%x.json", sum[:])
		_ = os.Remove(filepath.Join(".bap", "sessions", hashName))
		_ = os.Remove(filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(sessionID)+".watcher"))
		_ = os.Remove(watcherLivenessPath(sessionID))
	}
	if watchPID > 0 {
		// The pid marker and session.json are shared by every session on this agent process and are
		// overwritten by the newest one: only remove a marker that still names the ending session.
		removeOwnedMarker(sessionPIDMarkerPath(watchPID), sessionID)
		removeOwnedMarker(filepath.Join(".bap", "sessions", fmt.Sprintf("pid-%d.json", watchPID)), sessionID)
	}
	removeOwnedMarker(state.WorkspaceSessionPath(), sessionID)
	removeOwnedMarker(filepath.Join(".bap", "session.json"), sessionID)

	// Clean up legacy .bap-session.json if present
	for _, cand := range []string{".bap-session.json", "../.bap-session.json"} {
		if data, err := os.ReadFile(cand); err == nil {
			var sInfo struct {
				SessionID string `json:"session_id"`
			}
			if json.Unmarshal(data, &sInfo) == nil {
				if sInfo.SessionID == "" || sInfo.SessionID == sessionID {
					_ = os.Remove(cand)
				}
			}
		}
	}
	// Purge dead session markers to prevent local state residue
	cleanupStaleSessionMarkers()
}

// cleanupStaleSessionMarkers scans .bapstate/sessions/ (and legacy .bap/sessions/) and removes orphaned markers for dead processes.
func cleanupStaleSessionMarkers() {
	searchDirs := []string{state.SessionsDir(), filepath.Join(".bap", "sessions")}

	// 1. Build map of current active session per PID
	activeSessionByPID := make(map[int]string)
	for _, sessionsDir := range searchDirs {
		entries, err := os.ReadDir(sessionsDir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasPrefix(entry.Name(), "pid-") && strings.HasSuffix(entry.Name(), ".json") {
				path := filepath.Join(sessionsDir, entry.Name())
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
						}
					}
				}
			}
		}
	}

	for _, sessionsDir := range searchDirs {
		entries, err := os.ReadDir(sessionsDir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "pid-") {
				continue
			}
			path := filepath.Join(sessionsDir, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var marker struct {
				PID          int       `json:"pid"`
				SessionID    string    `json:"session_id"`
				ProcessBirth string    `json:"process_birth"`
				StartedAt    time.Time `json:"started_at"`
			}
			if err := json.Unmarshal(data, &marker); err == nil {
				alive := marker.PID > 0 && isProcessAlive(marker.PID)
				if alive && marker.ProcessBirth != "" && marker.PID > 0 {
					curBirth := processBirth(marker.PID)
					if curBirth != "" && curBirth != marker.ProcessBirth {
						alive = false
					}
				}
				superseded := false
				if alive && marker.PID > 0 {
					if activeSess, ok := activeSessionByPID[marker.PID]; ok && activeSess != marker.SessionID {
						superseded = true
					}
				}
				isTestSess := strings.Contains(strings.ToLower(marker.SessionID), "-test") ||
					strings.HasPrefix(marker.SessionID, "sess-test") ||
					strings.HasPrefix(marker.SessionID, "sess-bap200") ||
					strings.HasPrefix(marker.SessionID, "sess-hitl")
				expired := !IsWatcherAlive(marker.SessionID) && (isTestSess || time.Since(marker.StartedAt) > 15*time.Minute)

				if !alive || superseded || expired {
					_ = os.Remove(path)
					if marker.SessionID != "" {
						_ = os.Remove(sessionMarkerPath(marker.SessionID))
						sum := sha256.Sum256([]byte(marker.SessionID))
						_ = os.Remove(filepath.Join(".bap", "sessions", fmt.Sprintf("%x.json", sum[:])))
						_ = os.Remove(filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(marker.SessionID)+".watcher"))
						_ = os.Remove(watcherLivenessPath(marker.SessionID))
					}
					if marker.PID > 0 && !alive {
						_ = os.Remove(sessionPIDMarkerPath(marker.PID))
						_ = os.Remove(filepath.Join(".bap", "sessions", fmt.Sprintf("pid-%d.json", marker.PID)))
					}
				}
			}
		}
	}
}

// watcherLockStale is how long a watcher lock may go untouched before another watcher may take it
// over. A live watcher touches it every 2s, so this only matters after a crash or PID reuse.
const watcherLockStale = 30 * time.Second

// acquireWatcherLock guarantees one watcher per session. Without it, every hook that saw no fresh
// liveness file started another watcher, and each duplicate removed the shared liveness file on
// exit, which made the next hook start yet another. The lock holds the owner's PID and is touched
// on every tick, so a dead or hung owner is replaced and PID reuse cannot pin a lock forever.
func acquireWatcherLock(sessionID string) (release func(), ok bool) {
	p := filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(sessionID)+".lock")
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	me := strconv.Itoa(os.Getpid())
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = f.WriteString(me)
			_ = f.Close()
			return func() {
				if cur, e := os.ReadFile(p); e == nil && strings.TrimSpace(string(cur)) == me {
					_ = os.Remove(p)
				}
			}, true
		}
		info, statErr := os.Stat(p)
		if statErr == nil && time.Since(info.ModTime()) < watcherLockStale {
			data, _ := os.ReadFile(p)
			pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
			// pid==0: another starter created the file but has not written its PID yet.
			if pid == 0 || (pid != os.Getpid() && isProcessAlive(pid)) {
				return nil, false
			}
		}
		_ = os.Remove(p) // dead, stale or unreadable owner: take over
	}
	return nil, false
}

func touchWatcherLock(sessionID string) {
	p := filepath.Join(bapUserDir(), "watchers", sanitizeInstanceID(sessionID)+".lock")
	now := time.Now()
	_ = os.Chtimes(p, now, now)
}

// sessionMarkerGone reports, after two consecutive misses, that this session's marker was removed
// (SessionEnd, `bapedge sweep`, or cleanup). The watcher must stop: nothing is left to watch.
func sessionMarkerGone(sessionFile string, misses *int) bool {
	if _, err := os.Stat(sessionFile); os.IsNotExist(err) {
		*misses++
	} else {
		*misses = 0
	}
	return *misses >= 2
}

func runWatchLoop(watchPID int, serverURL, sessionID, appID string, instanceIDOpt ...string) {
	release, locked := acquireWatcherLock(sessionID)
	if !locked {
		fmt.Fprintf(os.Stderr, "[bapedge watch] a watcher is already running for session %s; exiting.\n", sessionID)
		return
	}
	defer release()

	instanceID := ""
	if len(instanceIDOpt) > 0 {
		instanceID = instanceIDOpt[0]
	}
	if instanceID == "" {
		instanceID = resolveDefaultInstanceID("")
	}

	// Signed-policy gate and freshness: the watcher does not start on tampered rules (it waits
	// for the control plane to re-issue them), then keeps this machine in step with admin
	// changes every few seconds. If the control plane is unreachable the last signed rules stay.
	if _, gateErr := config.WaitForTrustedPolicy(serverURL, 5*time.Second, 0, os.Stderr); gateErr != nil {
		fmt.Fprintf(os.Stderr, "[BAP ZERO-TRUST] watcher not started: %v\n", gateErr)
		return
	}
	syncCtx, stopSync := context.WithCancel(context.Background())
	defer stopSync()
	go policystore.New(policystore.DefaultPolicyDir()).RunSyncLoop(syncCtx, serverURL, policystore.DefaultSyncInterval)

	initialPrompt := strings.TrimSpace(os.Getenv("BAP_USER_PROMPT"))

	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}
	hostname, _ := os.Hostname()

	// 1. Ensure isolated per-session marker exists
	writeSessionMarker(sessionID, serverURL, appID, username, hostname, initialPrompt, watchPID, instanceID)

	// 2. Enroll session into central control plane (idempotent)
	startPayload := map[string]any{
		"session_id":  sessionID,
		"app_id":      appID,
		"instance_id": instanceID,
		"user_id":     username,
		"hostname":    hostname,
		"client_pid":  watchPID,
		"user_prompt": initialPrompt,
	}
	_ = postJSONQuick(serverURL+"/api/v1/sessions/start", startPayload)

	// Advertise liveness so hooks can tell a watcher exists for this session.
	livenessPath := watcherLivenessPath(sessionID)
	touchWatcherLiveness(livenessPath, watchPID)
	defer os.Remove(livenessPath)

	// For Antigravity sessions, start continuous transcript prompt tailing
	if appID == "antigravity" || strings.Contains(strings.ToLower(appID), "antigravity") {
		stopTail := startAntigravityPromptTail(sessionID, serverURL)
		if stopTail != nil {
			defer stopTail()
		}
	}

	// 3. Continuous Heartbeat and Liveness Monitor
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	deadCheckCount := 0
	sessionFile := sessionMarkerPath(sessionID)
	heartbeatCounter := 0
	lastReportingStatus := "starting"

	markerMisses := 0
	for range ticker.C {
		// The session ended (marker removed): stop instead of resurrecting the liveness file and
		// outliving a long-lived parent such as the terminal or desktop app.
		if watchPID > 0 && sessionMarkerGone(sessionFile, &markerMisses) {
			_ = os.Remove(livenessPath)
			return
		}
		touchWatcherLock(sessionID)
		touchWatcherLiveness(livenessPath, watchPID)

		// If watchPID was not specified at launch, look for it in local session marker
		if watchPID <= 0 {
			if data, err := os.ReadFile(sessionFile); err == nil {
				var sInfo struct {
					PID int `json:"pid"`
				}
				if json.Unmarshal(data, &sInfo) == nil && sInfo.PID > 0 {
					watchPID = sInfo.PID
				}
			}
			if watchPID <= 0 {
				for _, loc := range []string{".bap-session.json", "../.bap-session.json"} {
					if data, err := os.ReadFile(loc); err == nil {
						var sInfo struct {
							PID int `json:"pid"`
						}
						if json.Unmarshal(data, &sInfo) == nil && sInfo.PID > 0 {
							watchPID = sInfo.PID
							break
						}
					}
				}
			}
		}

		// Only check process termination if a valid target PID was specified
		if watchPID > 0 {
			if !isProcessAlive(watchPID) {
				deadCheckCount++
				if deadCheckCount >= 3 {
					// Workload confirmed terminated (exit, Ctrl+C, or window close)
					endPayload := map[string]any{
						"session_id": sessionID,
						"reason":     "Workload process exited cleanly",
					}
					_ = postJSONQuick(serverURL+"/api/v1/sessions/end", endPayload)
					cleanupSessionMarker(sessionID, watchPID)
					return
				}
			} else {
				deadCheckCount = 0
			}
		} else {
			// Fallback: If no target PID, exit only if this specific session's marker was deleted
			if _, err := os.Stat(sessionFile); os.IsNotExist(err) {
				if _, err2 := os.Stat(".bap-session.json"); os.IsNotExist(err2) {
					return
				}
			}
		}

		// Keep alive & pulse heartbeat continuously
		statusHB, reasonHB, _ := pulseHeartbeat(serverURL, sessionID)
		if statusHB == "missing" {
			statusHB, reasonHB = recoverMissingSession(context.Background(), httptransport.New(2*time.Second), serverURL, sessionID, appID, watchPID)
		}
		if statusHB != lastReportingStatus {
			switch statusHB {
			case "":
				fmt.Fprintln(os.Stderr, "[bapedge watch] Control plane unavailable; local enforcement continues.")
			case "missing":
				fmt.Fprintln(os.Stderr, "[bapedge watch] Session reporting recovery pending; local enforcement continues.")
			case "unauthenticated":
				fmt.Fprintln(os.Stderr, "[bapedge watch] Control plane rejected workstation identity; renew enrollment to restore reporting.")
			}
			lastReportingStatus = statusHB
		}
		if statusHB == "ok" {
			// Replay prompts the hook could not deliver (first on a fresh session, then
			// every few ticks) in the background so the heartbeat loop never stalls.
			if heartbeatCounter == 0 || heartbeatCounter%3 == 0 {
				go flushPromptSpool(serverURL, "")
			}
			heartbeatCounter++
			if heartbeatCounter%5 == 0 {
				go func() {
					_, _ = audit.FlushOfflineAudit(serverURL, "")
				}()
			}
		}
		if statusHB == "closed" {
			cleanupSessionMarker(sessionID, watchPID)
			return
		}
		if statusHB == "stopped" {
			// An administrator stopped this session. End the workload, but write no revocation
			// marker: the user may start a new session.
			fmt.Fprintf(os.Stderr, "[bapedge watch] Session %s stopped by administrator.\n", sessionID)
			if watchPID > 0 {
				killProcessPID(watchPID)
			}
			cleanupSessionMarker(sessionID, watchPID)
			return
		}
		syncRevocationsFast(serverURL, "policy.cedar")
		revokedByState := isSessionRevokedInState(sessionID)

		if statusHB == "revoked" || revokedByState {
			reason := reasonHB
			if reason == "" {
				reason = "Session authority revoked by administrator (synced policy state)"
			}
			fmt.Fprintf(os.Stderr, "[bapedge watch] 🚨 Session %s REVOKED by control plane: %s\n", sessionID, reason)
			writeLocalRevoked(sessionID, reason)
			if watchPID > 0 {
				fmt.Fprintf(os.Stderr, "[bapedge watch] ⚡ Terminating revoked agent workload (PID: %d)...\n", watchPID)
				killProcessPID(watchPID)
			}
			// Immediately attest and report back to control plane that central stop action reached edge and was enforced
			stopAttest := []map[string]any{{
				"event_id":     fmt.Sprintf("ev-stop-enforced-%s-%d", sessionID, time.Now().UnixNano()),
				"session_id":   sessionID,
				"source":       appID,
				"executable":   "bapedge.exe",
				"full_command": "SESSION_STOP_ENFORCED",
				"decision":     "deny",
				"reason":       fmt.Sprintf("Central stop session action reached edge: terminated workload PID %d (%s)", watchPID, reason),
				"timestamp":    time.Now().UTC().Format(time.RFC3339Nano),
			}}
			_ = postJSONQuick(serverURL+"/api/v1/audit/ingest", stopAttest)
			cleanupSessionMarker(sessionID, watchPID)
			return
		}

		if statusHB == "quarantined" {
			reason := reasonHB
			if reason == "" {
				reason = "Endpoint quarantined by control plane due to missing heartbeats or hook tampering"
			}
			fmt.Fprintf(os.Stderr, "[bapedge watch] 🛑 Endpoint %s QUARANTINED by control plane: %s\n", sessionID, reason)
			_ = fim.SetQuarantineStatus(".", true, reason)
		} else if statusHB == "ok" {
			_ = fim.SetQuarantineStatus(".", false, "")
		}
	}
}

func killProcessPID(pid int) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	if runtime.GOOS == "windows" {
		_ = exec.Command("taskkill", "/F", "/T", "/PID", fmt.Sprintf("%d", pid), "/FI", "IMAGENAME ne bapcontrolplane.exe").Run()
	} else {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
}

func writeLocalRevoked(sessionID, reason string) {
	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}
	marker := map[string]any{
		"session_id": sessionID,
		"user_id":    username,
		"status":     "revoked",
		"revoked_at": time.Now().UTC(),
		"reason":     reason,
	}
	if data, err := json.MarshalIndent(marker, "", "  "); err == nil {
		_ = os.WriteFile(".bap-revoked", data, 0600)
		_ = os.WriteFile("../.bap-revoked", data, 0600)
	}
}

func isSessionRevokedInState(sessionID string) bool {
	var data []byte
	var err error
	for _, cand := range []string{filepath.Join(".bap", "policy-state.json"), "policy-state.json", filepath.Join("..", ".bap", "policy-state.json"), filepath.Join("..", "policy-state.json")} {
		if d, e := os.ReadFile(cand); e == nil {
			data = d
			err = nil
			break
		} else {
			err = e
		}
	}
	if err != nil {
		return false
	}
	var st struct {
		KillSwitch      bool     `json:"kill_switch"`
		RevokedSessions []string `json:"revoked_sessions"`
	}
	if json.Unmarshal(data, &st) != nil {
		return false
	}
	if st.KillSwitch {
		return true
	}
	sessLower := strings.ToLower(sessionID)
	for _, rev := range st.RevokedSessions {
		revLower := strings.ToLower(strings.TrimSpace(rev))
		if revLower != "" && (strings.Contains(sessLower, revLower) || strings.Contains(revLower, sessLower)) {
			return true
		}
	}
	return false
}

func pulseHeartbeat(serverURL, sessionID string) (string, string, int64) {
	body, err := json.Marshal(map[string]any{"session_id": sessionID})
	if err != nil {
		return "", "", 0
	}
	client := httptransport.New(2 * time.Second)
	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		req, reqErr := http.NewRequest("POST", serverURL+"/api/v1/sessions/heartbeat", bytes.NewReader(body))
		var r *http.Response
		if reqErr == nil {
			req.Header.Set("Content-Type", "application/json")
			if tok := resolveStoredSessionToken(); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			r, err = client.Do(req)
		} else {
			r, err = client.Post(serverURL+"/api/v1/sessions/heartbeat", "application/json", bytes.NewReader(body))
		}
		if err == nil && (r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden) {
			closeHeartbeatResponse(r)
			return "unauthenticated", "Workstation identity rejected", 0
		}
		if err == nil && r.StatusCode == http.StatusNotFound {
			closeHeartbeatResponse(r)
			return "missing", "Control plane no longer recognizes session", 0
		}
		if err == nil && r.StatusCode == http.StatusOK {
			resp = r
			break
		}
		if r != nil {
			closeHeartbeatResponse(r)
		}
		if attempt == 0 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	if resp == nil {
		return "", "", 0
	}
	defer resp.Body.Close()
	var res struct {
		Status    string `json:"status"`
		Action    string `json:"action"`
		Reason    string `json:"reason"`
		ScanEpoch int64  `json:"scan_epoch"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err == nil {
		if res.Status == "closed" {
			if res.Action == "kill" {
				return "stopped", res.Reason, res.ScanEpoch
			}
			return "closed", res.Reason, res.ScanEpoch
		}
		if res.Status == "revoked" || res.Action == "terminate" {
			return "revoked", res.Reason, res.ScanEpoch
		}
		if res.Status == "quarantined" || res.Action == "quarantine" {
			return "quarantined", res.Reason, res.ScanEpoch
		}
		if res.Status == "alive" || res.Status == "ok" || res.Status == "active" {
			return "ok", "", res.ScanEpoch
		}
		return "", res.Reason, res.ScanEpoch
	}
	return "", "", 0
}

func postJSONQuick(url string, payload any) error {
	queued, queueErr := queueSessionReport(url, payload)
	if queueErr != nil {
		fmt.Fprintf(os.Stderr, "BAP reporting: durable outbox unavailable: %v\n", queueErr)
	}
	err := postJSONWithRetry(url, payload, 2, 100*time.Millisecond)
	if err == nil {
		removeDeliveredSessionReport(queued)
	}
	return err
}

func postJSONWithRetry(url string, payload any, maxAttempts int, initialBackoff time.Duration) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := httptransport.New(1 * time.Second)
	var lastErr error
	backoff := initialBackoff
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, reqErr := http.NewRequest("POST", url, bytes.NewReader(body))
		var resp *http.Response
		if reqErr == nil {
			req.Header.Set("Content-Type", "application/json")
			if tok := resolveStoredSessionToken(); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			resp, err = client.Do(req)
		} else {
			resp, err = client.Post(url, "application/json", bytes.NewReader(body))
		}
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("HTTP status %d", resp.StatusCode)
		} else {
			lastErr = err
			errStr := strings.ToLower(err.Error())
			// Fast-fail on fatal network errors: no DNS host, connection refused, offline sandbox
			if strings.Contains(errStr, "no such host") || strings.Contains(errStr, "connection refused") || strings.Contains(errStr, "network is unreachable") {
				break
			}
		}
		if attempt < maxAttempts {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	return lastErr
}
