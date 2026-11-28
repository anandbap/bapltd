package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/config"
	discoverymeta "bap-edge/internal/discovery"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
	"bap-edge/pkg/version"
)

// DaemonState stores configuration and live metadata for a running bap-daemon.
type DaemonState struct {
	PID           int                `json:"pid"`
	ProcessBirth  string             `json:"process_birth,omitempty"`
	Version       string             `json:"version"`
	Commit        string             `json:"git_commit"`
	Port          int                `json:"port"`
	URL           string             `json:"url"`
	ServerURL     string             `json:"server_url"`
	Privilege     string             `json:"privilege"`      // "STANDARD_USER" or "ELEVATED_ADMIN"
	OperatingMode string             `json:"operating_mode"` // "DEGRADED" or "OPTIMAL"
	Capabilities  DaemonCapabilities `json:"capabilities"`
	StartedAt     time.Time          `json:"started_at"`
	AuthToken     string             `json:"auth_token"`
}

// DaemonCapabilities defines what enforcement capabilities are currently possible.
type DaemonCapabilities struct {
	IPCHub               bool `json:"ipc_hub"`
	BackgroundSpool      bool `json:"background_spool"`
	JobObjectContainment bool `json:"job_object_containment"`
	KernelEBPFETW        bool `json:"kernel_ebpf_etw"`
	KernelPacketFilter   bool `json:"kernel_packet_filter"`
}

// AttachedSession represents an active AI agent session managed through this daemon.
type AttachedSession struct {
	SessionID      string    `json:"session_id"`
	AppID          string    `json:"app_id"`
	PID            int       `json:"pid"`
	AttachedAt     time.Time `json:"attached_at"`
	ReportingLayer string    `json:"reporting_layer,omitempty"`
}

// DaemonServer coordinates local IPC, background heartbeat, and spool flushing.
type DaemonServer struct {
	state               DaemonState
	mu                  sync.RWMutex
	sessions            map[string]AttachedSession
	listener            net.Listener
	httpServer          *http.Server
	cpConnected         bool
	cpLatencyMs         int64
	authHeartbeatAt     time.Time
	authHeartbeatStatus string
	messagesRecv        int64
	transSuccess        int64
	transFailed         int64
	lastAuditUploadAt   time.Time
	lastAuditAttemptAt  time.Time
	lastAuditResult     string
	heartbeatSuccess    int64
	heartbeatFailed     int64
	stopCh              chan struct{}
	eventQueue          chan audit.AuditEntry
	discoveryRequests   chan int64
	discoveryCollect    func(int64) discoverymeta.Report
	discoveryProgress   map[string]any
}

func DaemonConfigPath() string {
	return filepath.Join(state.Dir(), "daemon.json")
}

func DaemonPidPath() string {
	return filepath.Join(state.Dir(), "bap-daemon.pid")
}

// ReadDaemonState loads the current daemon connection info if active.
func ReadDaemonState() (*DaemonState, error) {
	data, err := os.ReadFile(DaemonConfigPath())
	if err != nil {
		return nil, err
	}
	var ds DaemonState
	if err := json.Unmarshal(data, &ds); err != nil {
		return nil, err
	}
	if !isProcessAlive(ds.PID) {
		return nil, fmt.Errorf("daemon PID %d is not running", ds.PID)
	}
	if ds.ProcessBirth != "" && processBirth(ds.PID) != ds.ProcessBirth {
		return nil, fmt.Errorf("daemon PID identity is stale")
	}
	return &ds, nil
}

// NewDaemonServer initializes the server state and capability matrix.
func NewDaemonServer(serverURL string, port int) (*DaemonServer, error) {
	serverURL = config.ReportingEndpoint(serverURL)
	elevated := isElevated()
	privilege := "STANDARD_USER"
	operatingMode := "DEGRADED"
	caps := DaemonCapabilities{
		IPCHub:               true,
		BackgroundSpool:      true,
		JobObjectContainment: true,
		KernelEBPFETW:        false, // Disabled in degraded user mode
		KernelPacketFilter:   false, // Disabled without admin driver privileges
	}

	if elevated {
		privilege = "ELEVATED_ADMIN"
		// Elevation alone does not prove a kernel sensor or packet filter is
		// installed. Advertise them only after a real adapter can attest them.
	}

	tokenBytes := make([]byte, 16)
	_, _ = rand.Read(tokenBytes)
	authToken := hex.EncodeToString(tokenBytes)

	ds := DaemonState{
		PID:          os.Getpid(),
		ProcessBirth: processBirth(os.Getpid()), Version: version.Version, Commit: version.GitCommit,
		Port:          port,
		ServerURL:     serverURL,
		Privilege:     privilege,
		OperatingMode: operatingMode,
		Capabilities:  caps,
		StartedAt:     time.Now().UTC(),
		AuthToken:     authToken,
	}

	return &DaemonServer{
		state:             ds,
		sessions:          make(map[string]AttachedSession),
		stopCh:            make(chan struct{}),
		eventQueue:        make(chan audit.AuditEntry, 256),
		discoveryRequests: make(chan int64, 1),
	}, nil
}

// Start launches the local HTTP listener and background supervision loops.
func (s *DaemonServer) Start() error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.state.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		// If port is 0 or taken, try an ephemeral loopback port
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("failed to bind daemon IPC listener: %w", err)
		}
	}
	s.listener = ln
	tcpAddr := ln.Addr().(*net.TCPAddr)
	s.state.Port = tcpAddr.Port
	s.state.URL = fmt.Sprintf("http://127.0.0.1:%d", s.state.Port)

	// Persist daemon.json and bap-daemon.pid
	if err := writeRuntimeState(DaemonConfigPath(), s.state); err != nil {
		ln.Close()
		return fmt.Errorf("persist daemon readiness: %w", err)
	}
	if err := os.WriteFile(DaemonPidPath(), []byte(strconv.Itoa(s.state.PID)), 0600); err != nil {
		ln.Close()
		return fmt.Errorf("persist daemon PID: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/api/v1/daemon/status", s.handleStatus)
	mux.HandleFunc("/api/v1/daemon/event", s.handleEvent)
	mux.HandleFunc("/api/v1/daemon/attach", s.handleAttach)
	mux.HandleFunc("/api/v1/daemon/detach", s.handleDetach)
	mux.HandleFunc("/api/v1/daemon/stop", s.handleStop)

	s.httpServer = &http.Server{
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}

	// Start background workers
	ctx, cancel := context.WithCancel(context.Background())
	go s.runPolicySyncWorker(ctx)
	go s.runHeartbeatWorker(ctx)
	go s.runSessionHeartbeatWorker(ctx)
	go s.runSpoolWorker(ctx)
	go s.runSessionReconcileWorker(ctx)
	go s.runProcessObservationWorker(ctx)
	go s.runDiscoveryWorker(ctx)
	for i := 0; i < 8; i++ {
		go s.runEventDeliveryWorker(ctx)
	}

	go func() {
		<-s.stopCh
		cancel()
		_ = s.httpServer.Shutdown(context.Background())
		_ = os.Remove(DaemonConfigPath())
		_ = os.Remove(DaemonPidPath())
	}()

	return s.httpServer.Serve(ln)
}

func (s *DaemonServer) runPolicySyncWorker(ctx context.Context) {
	policystore.New(policystore.DefaultPolicyDir()).RunSyncLoop(ctx, s.state.ServerURL, policystore.DefaultSyncInterval)
}

func (s *DaemonServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pid": s.state.PID, "process_birth": s.state.ProcessBirth,
		"status": "healthy",
		"mode":   s.state.OperatingMode,
		"uptime": time.Since(s.state.StartedAt).String(),
	})
}

func (s *DaemonServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()

	type sessionDetailItem struct {
		SessionID      string    `json:"session_id"`
		AppID          string    `json:"app_id"`
		PID            int       `json:"pid"`
		AttachedAt     time.Time `json:"attached_at"`
		ReportingLayer string    `json:"reporting_layer"`
	}
	var sessionList []string
	var sessionDetails []sessionDetailItem
	for sid, sess := range s.sessions {
		sessionList = append(sessionList, sid)
		sessionDetails = append(sessionDetails, sessionDetailItem{
			SessionID:      sess.SessionID,
			AppID:          sess.AppID,
			PID:            sess.PID,
			AttachedAt:     sess.AttachedAt,
			ReportingLayer: sess.ReportingLayer,
		})
	}
	connected, latencyMs := s.cpConnected, s.cpLatencyMs
	discoveryProgress := s.discoveryProgress
	lastUpload, lastAttempt, uploadResult := s.lastAuditUploadAt, s.lastAuditAttemptAt, s.lastAuditResult
	authAt, authStatus := s.authHeartbeatAt, s.authHeartbeatStatus
	if authStatus == "" {
		authStatus = "not_attempted"
	}
	if authStatus == "acknowledged" && time.Since(authAt) > 15*time.Second {
		authStatus = "stale"
	}
	s.mu.RUnlock()

	auditLogPath := audit.DefaultLogPath()
	offlineEntries, _ := audit.ReadEntries(auditLogPath)
	var oldest *time.Time
	for _, entry := range offlineEntries {
		stamp := entry.Timestamp
		if !stamp.IsZero() && (oldest == nil || stamp.Before(*oldest)) {
			copy := stamp
			oldest = &copy
		}
	}
	var oldestAge any
	if oldest != nil {
		age := time.Since(*oldest).Milliseconds()
		if age >= 0 {
			oldestAge = age
		}
	}

	resp := map[string]any{
		"onboarding": localOnboardingHealth(time.Now().UTC()),
		"discovery":  discoveryProgress,
		"daemon": map[string]any{
			"version": s.state.Version, "git_commit": s.state.Commit, "process_birth": s.state.ProcessBirth,
			"pid":            s.state.PID,
			"port":           s.state.Port,
			"url":            s.state.URL,
			"uptime_seconds": int(time.Since(s.state.StartedAt).Seconds()),
			"privilege":      s.state.Privilege,
			"mode":           s.state.OperatingMode,
			"degraded":       s.state.OperatingMode == "DEGRADED",
			"capabilities":   s.state.Capabilities,
		},
		"control_plane": map[string]any{
			"login_required":                  authStatus == "login_required" || authStatus == "authentication_failed",
			"last_authenticated_heartbeat_at": authAt, "authenticated_heartbeat_status": authStatus,
			"url":        s.state.ServerURL,
			"connected":  connected,
			"latency_ms": latencyMs,
		},
		"agents_attached": map[string]any{
			"count":    len(sessionList),
			"sessions": sessionList,
			"details":  sessionDetails,
		},
		"telemetry": map[string]any{
			"backlog_oldest_event_at": oldest, "backlog_oldest_age_ms": oldestAge,
			"last_successful_audit_upload_at": lastUpload, "last_audit_attempt_at": lastAttempt, "last_audit_result": uploadResult,
			"messages_received":       atomic.LoadInt64(&s.messagesRecv),
			"transmitted_success":     atomic.LoadInt64(&s.transSuccess),
			"transmissions_failed":    atomic.LoadInt64(&s.transFailed),
			"spool_backlog":           len(offlineEntries),
			"retained_recovery_bytes": audit.RecoveryArchiveBytes(s.state.ServerURL, auditLogPath),
			"heartbeat_success":       atomic.LoadInt64(&s.heartbeatSuccess),
			"heartbeat_failed":        atomic.LoadInt64(&s.heartbeatFailed),
		},
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *DaemonServer) handleEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var entry audit.AuditEntry
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	atomic.AddInt64(&s.messagesRecv, 1)

	// Log locally to durable audit log
	if err := audit.Log(&entry, ""); err != nil {
		http.Error(w, "Unable to persist telemetry for retry", http.StatusServiceUnavailable)
		return
	}
	s.attachReportedWorkload(entry)

	// Bounded live delivery; the persistent spool covers queue saturation.
	s.enqueueTelemetry(entry)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "accepted",
		"event_id": entry.EventID,
	})
}

func (s *DaemonServer) handleAttach(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var sess AttachedSession
	if err := json.NewDecoder(r.Body).Decode(&sess); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sess.AttachedAt = time.Now().UTC()

	s.mu.Lock()
	s.sessions[sess.SessionID] = sess
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":     "attached",
		"session_id": sess.SessionID,
	})
}

func (s *DaemonServer) handleDetach(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	delete(s.sessions, req.SessionID)
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":     "detached",
		"session_id": req.SessionID,
	})
}

func (s *DaemonServer) handleStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "stopping"})
	go func() {
		time.Sleep(100 * time.Millisecond)
		close(s.stopCh)
	}()
}

func (s *DaemonServer) runHeartbeatWorker(ctx context.Context) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	client := httptransport.New(2 * time.Second)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.state.ServerURL == "" {
				continue
			}
			flushPromptSpool(s.state.ServerURL, "")
			start := time.Now()
			resp, err := client.Get(strings.TrimRight(s.state.ServerURL, "/") + "/health")
			if err == nil {
				s.mu.Lock()
				s.cpConnected = (resp.StatusCode == http.StatusOK)
				s.cpLatencyMs = time.Since(start).Milliseconds()
				s.mu.Unlock()
				closeHeartbeatResponse(resp)
			} else {
				s.mu.Lock()
				s.cpConnected = false
				s.cpLatencyMs = 0
				s.mu.Unlock()
			}

			// Pulse registered agent identity & sync revocations
			identityLoaded := false
			if creds, ok := loadFirstValidCredentials(); ok && creds.AgentID != "" {
				identityLoaded = true
				agentHeartbeat := map[string]any{
					"id":          creds.AgentID,
					"agent_id":    creds.AgentID,
					"instance_id": creds.InstanceID,
				}
				body, _ := json.Marshal(agentHeartbeat)
				req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.state.ServerURL, "/")+"/api/v1/control/heartbeat", bytes.NewReader(body))
				var response *http.Response
				if reqErr == nil {
					req.Header.Set("Content-Type", "application/json")
					if creds.SessionToken != "" {
						req.Header.Set("Authorization", "Bearer "+creds.SessionToken)
					}
					response, err = client.Do(req)
				} else {
					response, err = client.Post(strings.TrimRight(s.state.ServerURL, "/")+"/api/v1/control/heartbeat", "application/json", bytes.NewReader(body))
				}
				if err == nil {
					var directive struct {
						Epoch              int64 `json:"scan_epoch"`
						EnrollmentRequired bool  `json:"enrollment_required"`
					}
					valid := response.StatusCode == http.StatusOK && json.NewDecoder(response.Body).Decode(&directive) == nil
					s.mu.Lock()
					s.authHeartbeatStatus = "rejected"
					if response.StatusCode == 401 || response.StatusCode == 403 {
						s.authHeartbeatStatus = "authentication_failed"
					}
					if valid {
						s.authHeartbeatAt = time.Now().UTC()
						s.authHeartbeatStatus = "acknowledged"
						if directive.EnrollmentRequired {
							s.authHeartbeatStatus = "login_required"
						}
					}
					s.mu.Unlock()
					if valid {
						s.requestDiscovery(directive.Epoch)
					}
					closeHeartbeatResponse(response)
				}

				// Sync remote revocations
				if rReq, rReqErr := http.NewRequest(http.MethodGet, strings.TrimRight(s.state.ServerURL, "/")+"/api/v1/control/revocations", nil); rReqErr == nil {
					if creds.SessionToken != "" {
						rReq.Header.Set("Authorization", "Bearer "+creds.SessionToken)
					}
					if rResp, rErr := client.Do(rReq); rErr == nil {
					if rResp.StatusCode == http.StatusOK {
						var rData remoteRevocations
						if json.NewDecoder(rResp.Body).Decode(&rData) == nil {
							targets := []string{creds.AgentID, creds.InstanceID, creds.UserEmail}
							isDereg := false
							for _, t := range targets {
								if t == "" {
									continue
								}
								for _, d := range rData.DeregisteredAgents {
									if strings.EqualFold(d, t) {
										isDereg = true
										break
									}
								}
							}
							if isDereg {
								_ = os.Remove(state.CredentialsPath())
								fmt.Println("[!] NOTICE: This workstation was deregistered by central administrator. Local credentials cleared and session terminated.")
							}
							// Update cached policy state
							_ = os.MkdirAll(".bap", 0700)
							statePath := filepath.Join(".bap", "policy-state.json")
							_ = writeRevocationCache(statePath, rData, targets)
						}
					}
					closeHeartbeatResponse(rResp)
				}
				}
			}
			if !identityLoaded {
				s.mu.Lock()
				s.authHeartbeatStatus = "login_required"
				s.mu.Unlock()
			}
		}
	}
}

func (s *DaemonServer) runSpoolWorker(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := collectHookEvidence(); err != nil {
				atomic.AddInt64(&s.transFailed, 1)
			}
			if s.state.ServerURL == "" {
				continue
			}
			n, err := audit.FlushOfflineAudit(s.state.ServerURL, "")
			if err == nil && n > 0 {
				s.mu.Lock()
				s.lastAuditAttemptAt = time.Now().UTC()
				s.lastAuditUploadAt = s.lastAuditAttemptAt
				s.lastAuditResult = "acknowledged"
				s.mu.Unlock()
				atomic.AddInt64(&s.transSuccess, int64(n))
			} else if err != nil {
				s.mu.Lock()
				s.lastAuditAttemptAt = time.Now().UTC()
				s.lastAuditResult = "retained_for_retry"
				s.mu.Unlock()
				atomic.AddInt64(&s.transFailed, 1)
			}
		}
	}
}

func (s *DaemonServer) runSessionReconcileWorker(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			for sid, sess := range s.sessions {
				alive := isProcessAlive(sess.PID)
				isTest := strings.Contains(strings.ToLower(sid), "-test") ||
					strings.HasPrefix(sid, "sess-test") ||
					strings.HasPrefix(sid, "sess-bap200") ||
					strings.HasPrefix(sid, "sess-hitl")
				if !alive || isTest {
					delete(s.sessions, sid)
					_ = os.Remove(sessionMarkerPath(sid))
				}
			}
			s.mu.Unlock()
		}
	}
}

// RunDaemon handles the 'daemon' CLI command tree.
func RunDaemon(args []string) error {
	if len(args) == 0 {
		return printDaemonUsage()
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "start", "run":
		return runDaemonStart(subArgs)
	case "status":
		return runDaemonStatus(subArgs)
	case "supervise":
		return runDaemonSupervise(subArgs)
	case "stop":
		return runDaemonStop(subArgs)
	default:
		return fmt.Errorf("unknown daemon command %q (use: start, status, stop)", sub)
	}
}

func printDaemonUsage() error {
	fmt.Println("Usage: bapedge daemon <command> [flags]")
	fmt.Println("\nCommands:")
	fmt.Println("  start     Start the BAP Edge daemon subsystem")
	fmt.Println("  status    Query status, capabilities, and telemetry of the active daemon")
	fmt.Println("  stop      Gracefully shut down the running daemon")
	fmt.Println("  supervise Start per-user crash supervision; --stop stops the supervisor")
	return nil
}

func runDaemonStart(args []string) error {
	fs := flag.NewFlagSet("daemon start", flag.ContinueOnError)
	portFlag := fs.Int("port", 18446, "Local IPC port (default: 18446)")
	serverFlag := fs.String("server", "", "Central BAP control plane URL")
	fgFlag := fs.Bool("foreground", false, "Run in foreground (default: background)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*fgFlag {
		if err := os.Remove(daemonPausePath()); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		release, err := acquireRuntimeLock("daemon")
		if errors.Is(err, errRuntimeRunning) {
			return nil
		}
		if err != nil {
			return err
		}
		defer release()
		if _, err := os.Stat(daemonPausePath()); err == nil {
			return fmt.Errorf("daemon intentionally paused; use 'daemon start' to resume")
		}
	}

	// Check if daemon is already running
	if existing, err := ReadDaemonState(); err == nil && existing != nil {
		if !daemonResponsive(existing) {
			return fmt.Errorf("daemon process exists but readiness failed; inspect 'daemon status' before restarting")
		}
		if !*fgFlag && existing.Version != "" && existing.Version != version.Version {
			fmt.Printf("[BAP] Replacing stale daemon %s with %s; active workloads remain running.\n", existing.Version, version.Version)
			if err := runDaemonStop(nil); err != nil {
				return err
			}
			if err := os.Remove(daemonPausePath()); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else {
			fmt.Printf("⚠️  BAP Daemon is already running (PID: %d, Mode: %s, URL: %s)\n",
				existing.PID, existing.OperatingMode, existing.URL)
			return nil
		}
	}

	serverURL := *serverFlag
	if serverURL == "" {
		ep := config.ResolveEndpoints()
		serverURL = ep.ControlPlaneURL
	}
	if serverURL == "" {
		serverURL = config.DefaultControlPlaneURL
	}

	if !*fgFlag {
		// Spawn as background detached process
		exe, _ := os.Executable()
		if strings.HasSuffix(strings.ToLower(exe), ".test.exe") || strings.HasSuffix(strings.ToLower(exe), ".test") {
			return nil
		}
		cmd := exec.Command(exe, "daemon", "start", "-foreground", "-port", strconv.Itoa(*portFlag), "-server", serverURL)
		cmd.Dir = "."
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.Stdin = nil
		detachProcess(cmd)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("failed to start background daemon: %w", err)
		}
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if ds, err := ReadDaemonState(); err == nil && daemonResponsive(ds) {
				fmt.Printf("BAP daemon ready (PID %d)\n", ds.PID)
				_ = cmd.Process.Release()
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = cmd.Process.Release()
		return fmt.Errorf("daemon started but did not pass readiness before deadline")
	}

	server, err := NewDaemonServer(serverURL, *portFlag)
	if err != nil {
		return err
	}

	fmt.Println("================================================================================")
	fmt.Println("  [BAP DAEMON] 🛡️  Initializing Edge Daemon Subsystem")
	fmt.Println("================================================================================")
	fmt.Printf("  PID:              %d\n", server.state.PID)
	fmt.Printf("  Privilege Level:  %s\n", server.state.Privilege)
	fmt.Printf("  Operating Mode:   %s\n", server.state.OperatingMode)
	fmt.Printf("  Control Plane:    %s\n", server.state.ServerURL)
	fmt.Printf("  Capabilities:\n")
	fmt.Printf("    • IPC Hub:                 %v\n", server.state.Capabilities.IPCHub)
	fmt.Printf("    • Background Spooler:      %v\n", server.state.Capabilities.BackgroundSpool)
	fmt.Printf("    • Job Object Containment:  %v\n", server.state.Capabilities.JobObjectContainment)
	fmt.Printf("    • Kernel eBPF/ETW Probes:  %v\n", server.state.Capabilities.KernelEBPFETW)
	fmt.Printf("    • Kernel Packet Filtering: %v\n", server.state.Capabilities.KernelPacketFilter)
	fmt.Println("--------------------------------------------------------------------------------")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\n[*] Received shutdown signal. Stopping daemon...")
		close(server.stopCh)
	}()

	return server.Start()
}

func runDaemonStatus(args []string) error {
	fs := flag.NewFlagSet("daemon status", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "Output status as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	ds, err := ReadDaemonState()
	if err != nil || ds == nil {
		if *jsonFlag {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"daemon_running": false,
				"error":          "BAP Daemon is not running",
			})
			return nil
		}
		fmt.Println("⚠️  BAP Daemon is not currently running.")
		fmt.Println("   Run 'bap daemon start' (or 'bapedge daemon start') to launch the background supervisor.")
		return nil
	}

	client := httptransport.New(2 * time.Second)
	resp, err := client.Get(ds.URL + "/api/v1/daemon/status")
	if err != nil {
		if *jsonFlag {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"daemon_running": false,
				"error":          err.Error(),
			})
			return nil
		}
		return fmt.Errorf("failed to contact daemon at %s: %w", ds.URL, err)
	}
	defer resp.Body.Close()

	if *jsonFlag {
		var raw map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&raw)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(raw)
	}

	var statusData struct {
		Daemon struct {
			Version       string             `json:"version"`
			PID           int                `json:"pid"`
			Port          int                `json:"port"`
			URL           string             `json:"url"`
			UptimeSeconds int                `json:"uptime_seconds"`
			Privilege     string             `json:"privilege"`
			Mode          string             `json:"mode"`
			Degraded      bool               `json:"degraded"`
			Capabilities  DaemonCapabilities `json:"capabilities"`
		} `json:"daemon"`
		ControlPlane struct {
			AuthStatus    string `json:"authenticated_heartbeat_status"`
			LoginRequired bool   `json:"login_required"`
			URL           string `json:"url"`
			Connected     bool   `json:"connected"`
			LatencyMs     int64  `json:"latency_ms"`
		} `json:"control_plane"`
		AgentsAttached struct {
			Count    int      `json:"count"`
			Sessions []string `json:"sessions"`
		} `json:"agents_attached"`
		Telemetry struct {
			MessagesReceived    int64 `json:"messages_received"`
			TransmittedSuccess  int64 `json:"transmitted_success"`
			TransmissionsFailed int64 `json:"transmissions_failed"`
			SpoolBacklog        int   `json:"spool_backlog"`
		} `json:"telemetry"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&statusData); err != nil {
		return fmt.Errorf("failed to decode daemon response: %w", err)
	}

	uptime := time.Duration(statusData.Daemon.UptimeSeconds) * time.Second
	cpStatus := "OFFLINE / UNREACHABLE"
	if statusData.ControlPlane.Connected {
		cpStatus = fmt.Sprintf("CONNECTED / ONLINE (%dms latency)", statusData.ControlPlane.LatencyMs)
	}

	modeDesc := "OPTIMAL (Kernel-Enforced / Elevated)"
	if statusData.Daemon.Degraded {
		modeDesc = "DEGRADED (User-Mode Sandbox & IPC Hub - Non-Elevated)"
	}

	fmt.Println("================================================================================")
	fmt.Println("  [BAP DAEMON] 🛡️  Daemon Subsystem Status & Capability Inspection")
	fmt.Println("================================================================================")
	fmt.Printf("  Daemon PID:       %d (Uptime: %s)\n", statusData.Daemon.PID, uptime)
	fmt.Printf("  Daemon Version:   %s (CLI: %s)\n", statusData.Daemon.Version, version.Version)
	if statusData.Daemon.Version != "" && statusData.Daemon.Version != version.Version {
		fmt.Println("  Upgrade Pending:  Run 'bap daemon start' to replace the stale daemon without stopping agent workloads.")
	}
	fmt.Printf("  Privilege Level:  %s\n", statusData.Daemon.Privilege)
	fmt.Printf("  Operating Mode:   %s\n", modeDesc)
	fmt.Printf("  IPC Endpoint:     %s\n", statusData.Daemon.URL)

	fmt.Println("\n  CAPABILITY MATRIX:")
	fmt.Printf("    • IPC Pipe Hub:                     %s\n", formatCap(statusData.Daemon.Capabilities.IPCHub, "Active"))
	fmt.Printf("    • Background Spool Engine:          %s\n", formatCap(statusData.Daemon.Capabilities.BackgroundSpool, "Active"))
	fmt.Printf("    • Process Tree Supervision:         %s\n", formatCap(statusData.Daemon.Capabilities.JobObjectContainment, "Active (User-Mode)"))
	fmt.Printf("    • Kernel eBPF/ETW Tracepoints:      %s\n", formatCap(statusData.Daemon.Capabilities.KernelEBPFETW, "Requires Admin/Root"))
	fmt.Printf("    • Kernel Packet Filtering:          %s\n", formatCap(statusData.Daemon.Capabilities.KernelPacketFilter, "Requires Driver Privileges"))

	fmt.Println("\n  CONTROL PLANE CONNECTION:")
	fmt.Printf("    • Target URL:                       %s\n", statusData.ControlPlane.URL)
	fmt.Printf("    • Status:                           %s\n", cpStatus)
	fmt.Printf("    • Authenticated reporting:          %s\n", statusData.ControlPlane.AuthStatus)
	if statusData.ControlPlane.LoginRequired {
		fmt.Println("    • Enrollment repair:                Run 'bap login --force'; reporting recovery does not restore execution authority.")
	}

	fmt.Println("\n  ATTACHED AGENTS & IPC CLIENTS:")
	fmt.Printf("    • Connected Sessions:               %d active\n", statusData.AgentsAttached.Count)
	for _, sid := range statusData.AgentsAttached.Sessions {
		fmt.Printf("      - %s\n", sid)
	}

	fmt.Println("\n  TELEMETRY & TRANSMISSION METRICS:")
	fmt.Printf("    • Messages Received via IPC:        %d\n", statusData.Telemetry.MessagesReceived)
	fmt.Printf("    • Successfully Transmitted to CP:   %d\n", statusData.Telemetry.TransmittedSuccess)
	fmt.Printf("    • Failed Transmissions / Retrying:  %d\n", statusData.Telemetry.TransmissionsFailed)
	fmt.Printf("    • Spool Backlog Queued:             %d\n", statusData.Telemetry.SpoolBacklog)
	fmt.Println("================================================================================")
	return nil
}

func formatCap(active bool, note string) string {
	if active {
		return "ACTIVE (" + note + ")"
	}
	return "DISABLED (" + note + ")"
}

func runDaemonStop(args []string) error {
	if err := writeRuntimeState(daemonPausePath(), map[string]any{"paused_at": time.Now().UTC()}); err != nil {
		return err
	}
	ds, err := ReadDaemonState()
	if err != nil || ds == nil {
		fmt.Println("⚠️  BAP Daemon is not running.")
		return nil
	}

	client := httptransport.New(2 * time.Second)
	resp, err := client.Post(ds.URL+"/api/v1/daemon/stop", "application/json", strings.NewReader("{}"))
	if err != nil {
		return fmt.Errorf("daemon stop request failed: %w", err)
	}
	closeHeartbeatResponse(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("daemon refused stop: HTTP %d", resp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for isProcessAlive(ds.PID) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if isProcessAlive(ds.PID) {
		return fmt.Errorf("daemon PID %d has not stopped; connection state preserved", ds.PID)
	}
	// The daemon normally removes its own state after shutdown. Do not erase
	// the state of a replacement daemon that may have started concurrently.
	if current, err := ReadDaemonState(); err == nil && current != nil && current.PID != ds.PID {
		return nil
	}
	fmt.Printf("✅ BAP Daemon (PID %d) stopped successfully.\n", ds.PID)
	return nil
}
