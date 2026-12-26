package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/attestation"
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/discovery"
	"bap-controlplane/internal/endpoint"
	"bap-controlplane/internal/governance"
	"bap-controlplane/internal/hitl"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/intent"
	"bap-controlplane/internal/notary"
	"bap-controlplane/internal/otc"
	"bap-controlplane/internal/pilot"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/privacy"
	"bap-controlplane/internal/registry"
	"bap-controlplane/internal/sandbox"
	"bap-controlplane/internal/session"
	"bap-controlplane/internal/syncstate"
	"bap-controlplane/internal/workload"
	"bap-controlplane/internal/writeapproval"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
	"bap-controlplane/pkg/version"
)

type DemoActionRecord struct {
	Type       string  `json:"type"`
	ActionID   string  `json:"action_id"`
	Command    string  `json:"command"`
	Decision   string  `json:"decision"`
	DurationMs float64 `json:"duration_ms"`
	Reason     string  `json:"reason"`
	ExitCode   int     `json:"exit_code"`
	Timestamp  string  `json:"timestamp"`
}

const demoIntentClassifierVersion = "bap-intent-rules-v1"

type Server struct {
	dbCA                dbAuthority
	durable             *durableState
	startStrict         bool
	shared              bool       // several nodes share one PostgreSQL database (cluster.go)
	mcp                 *mcpConfig // sign-in for MCP clients; nil unless configured
	lockDB              *sql.DB
	pilotRoster         *pilot.Roster
	pilotRosterRevision string
	registry            *registry.Store
	instances           *instances.Registry
	agentActivity       *agentActivity
	otcStore            *otc.Store
	minter              *authz.TokenMinter
	policyStore         *policy.Store
	policyKeyDir        string
	auditStore          *audit.Store
	auditSync           *syncstate.Store
	events              eventLog
	sessionStore        *session.Store
	govStore            *governance.Store
	notaryStore         *notary.Store
	ebpfProbe           *sandbox.EBPFProbe
	scanner             *discovery.Scanner
	inventory           *discovery.Inventory
	inventoryErr        error
	endpointMgr         *endpoint.Manager
	mux                 *http.ServeMux
	allowedOrigins      map[string]bool
	adminToken          string
	allowRemoteAdmin    bool
	demoMode            bool
	adminThrottleOnce   sync.Once
	adminThrottleState  *authFailureThrottle
	lastDemoMu          sync.RWMutex
	lastDemoAction      *DemoActionRecord
	envMode             string
	deviceSessionsMu    sync.RWMutex
	deviceSessions      map[string]*deviceAuthSession
	writeFailed         atomic.Bool // a change of this batch could not be recorded
	wrote               atomic.Bool // this batch wrote rows other nodes must read
	batch               *sql.Tx     // the running batch, while it holds the authority lock
	stats               authorityStats
	deviceUserCodes     map[string]*deviceAuthSession
	oidcConfigMu        sync.RWMutex
	oidcConfig          types.OIDCConfig

	activityMu       sync.RWMutex
	activities       []*types.AgentActivityEvent
	activitySubMu    sync.Mutex
	activitySubs     map[chan *types.AgentActivityEvent]struct{}
	categoriesMu     sync.RWMutex
	customCategories []types.WorkCategoryMeta
	feed             *nodeFeed // shared mode only
	minEdgeVersion   string
	saasTokenMgr     *authz.SaaSTokenManager
	intentMgr        *intent.IntentManager
	escalationMgr    *hitl.EscalationManager
	siemExporter     *audit.SIEMExporter
	recoveryMu       sync.Mutex
	recoveryRestores map[string]bool
	chainMu          sync.Mutex
	chainCached      map[string]any
	chainCachedAt    time.Time
	serverEpoch      string
	federatedMu      sync.RWMutex
	federatedBundles map[string]jose.JWKS
	liveBundles      map[string]jose.JWKS // from SPIRE's Workload API, as of liveAt
	liveAt           time.Time
	telemetryToken   string
	// writeApprovals holds approvals of degraded writes (ADR-011).
	writeApprovals *writeapproval.Store
	// access holds time-limited, approved exceptions to the grant rules.
	access         *access.Store
	workloadIssuer *workload.Issuer
}

type deviceAuthSession struct {
	DeviceCode   string
	UserCode     string
	ExpiresAt    time.Time
	Interval     int
	Status       string // "pending", "authorized", "expired"
	Provider     string
	ClientID     string
	Hostname     string
	BinaryHash   string
	PublicKey    string
	AppID        string
	DeviceType   string
	OS           string
	Arch         string
	IPAddress    string
	UserEmail    string
	Department   string
	Groups       []string
	SessionToken string
	AgentID      string
	InstanceID   string
	SPIFFEID     string
}

func NewServer(reg *registry.Store, otcStore *otc.Store, minter *authz.TokenMinter, policyStore *policy.Store, auditStore *audit.Store, sessionStore ...*session.Store) *Server {
	if policyStore == nil {
		policyStore = policy.NewStore("", "")
	}
	// Prompt text is reported unless the administrator turned it off fleet-wide.
	privacy.PromptContentAllowed = func() bool {
		return policyStore.PromptCaptureMode() != policy.PromptCaptureOff
	}
	if auditStore == nil {
		auditStore = audit.NewStore()
	}
	var sessStore *session.Store
	if len(sessionStore) > 0 && sessionStore[0] != nil {
		sessStore = sessionStore[0]
	} else {
		sessStore = session.NewStore()
	}
	govStore := governance.NewStore(policyStore, auditStore)
	notaryStore := notary.NewStore(os.Getenv("BAP_NOTARY_SIGNING_KEY"), "", auditStore)
	ebpfProbe := sandbox.NewEBPFProbe()
	scanner := discovery.NewScanner()
	inventory, inventoryErr := discovery.NewInventory(sessStore.PersistenceDB())
	// Derived when unset, so that every node, and a restarted one, signs step-up tokens alike.
	stepUpKey := os.Getenv("BAP_ENDPOINT_SIGNING_KEY")
	if stepUpKey == "" {
		stepUpKey = minter.DeriveKey("bap/endpoint-step-up")
	}
	endpointMgr := endpoint.NewManager(stepUpKey)
	s := &Server{
		registry:        reg,
		otcStore:        otcStore,
		minter:          minter,
		policyStore:     policyStore,
		auditStore:      auditStore,
		auditSync:       syncstate.New(),
		sessionStore:    sessStore,
		govStore:        govStore,
		notaryStore:     notaryStore,
		ebpfProbe:       ebpfProbe,
		scanner:         scanner,
		inventory:       inventory,
		inventoryErr:    inventoryErr,
		endpointMgr:     endpointMgr,
		saasTokenMgr:    authz.NewSaaSTokenManager(),
		intentMgr:       intent.NewIntentManager(minter.DeriveKey("bap/intent-attestation/v1")),
		escalationMgr:   hitl.NewEscalationManager("", 30*time.Second, 5),
		writeApprovals:  writeapproval.NewStore(),
		access:          access.NewStore(),
		workloadIssuer:  initWorkloadIssuer(sessStore.PersistenceDB()),
		instances:       instances.New(),
		agentActivity:   newAgentActivity(sessStore.PersistenceDB()),
		siemExporter:    audit.NewSIEMExporter(""),
		envMode:         "dev",
		deviceSessions:  make(map[string]*deviceAuthSession),
		deviceUserCodes: make(map[string]*deviceAuthSession),
		oidcConfig: types.OIDCConfig{
			Enabled:         true,
			Provider:        "entra",
			Scopes:          []string{"openid", "profile", "email", "groups"},
			VerificationURI: "https://login.microsoftonline.com/common/oauth2/deviceauth",
			ClaimDepartment: "department",
			ClaimGroups:     "groups",
			ClaimEmail:      "email",
		},
		mux:         http.NewServeMux(),
		serverEpoch: session.GenerateSessionID("cp"),
	}
	// Agent instances outlive a restart: without this a redeploy would orphan every running agent.
	if err := s.instances.Persist(sessStore.PersistenceDB()); err != nil {
		log.Printf("[WARN] agent instance registry is in memory only: %v", err)
	}
	// A pending sweep demand and the last report survive a restart the same way.
	if err := s.auditSync.Persist(sessStore.PersistenceDB()); err != nil {
		log.Printf("[WARN] audit sync state is in memory only: %v", err)
	}
	s.initActivityEngine()
	s.registerRoutes()

	// Background auto-reaper periodically sweeps dead ephemeral conversation sessions
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if s.sessionStore != nil {
				s.sessionStore.PurgeStale(15 * time.Minute)
			}
		}
	}()

	return s
}

func (s *Server) SetOIDCConfig(cfg types.OIDCConfig) {
	s.oidcConfigMu.Lock()
	defer s.oidcConfigMu.Unlock()
	s.oidcConfig = cfg
}

func (s *Server) GetOIDCConfig() types.OIDCConfig {
	s.oidcConfigMu.RLock()
	defer s.oidcConfigMu.RUnlock()
	return s.oidcConfig
}

func (s *Server) SetEnvironmentMode(mode string) {
	norm := strings.ToLower(strings.TrimSpace(mode))
	if norm == "prod" || norm == "production" {
		s.envMode = "prod"
	} else {
		s.envMode = "dev"
	}
}

func (s *Server) IsProductionMode() bool {
	return s.envMode == "prod"
}

func (s *Server) SetMinEdgeVersion(v string) {
	s.minEdgeVersion = strings.TrimSpace(v)
}

func (s *Server) SetAdminSecurity(token string, allowRemote bool) {
	s.adminToken = strings.TrimSpace(token)
	s.allowRemoteAdmin = allowRemote
}

// SetDemoMode enables destructive synthetic-data endpoints. It is disabled by
// default so a normal control plane can never reset live state through /demo.
func (s *Server) SetDemoMode(enabled bool) {
	s.demoMode = enabled
}

// SetAllowedOrigins configures exact browser origins; wildcard and null origins
// are deliberately unsupported. Call before serving requests.
func (s *Server) SetAllowedOrigins(origins []string) error {
	allowed := make(map[string]bool)
	for _, origin := range origins {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid browser origin %q: use scheme://host[:port]", origin)
		}
		allowed[origin] = true
	}
	s.allowedOrigins = allowed
	return nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(adminAuditedHeader)
		w.Header().Set("X-BAP-Server-Epoch", s.serverEpoch)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// "same-origin", not "no-referrer": with no-referrer browsers send `Origin: null` on
		// same-origin form POSTs (the device-login portal), which the origin check rightly rejects.
		// same-origin still never leaks the URL to another site.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		scheme := "http"
		fwdProto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		if r.TLS != nil || strings.EqualFold(fwdProto, "https") || strings.EqualFold(r.Header.Get("X-Forwarded-Ssl"), "on") || strings.EqualFold(r.Header.Get("Front-End-Https"), "on") {
			scheme = "https"
		}
		host := r.Host
		if fwdHost := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fwdHost != "" {
			host = fwdHost
		}
		sameOrigin := scheme + "://" + host
		isSameOrigin := (origin == sameOrigin) ||
			(origin == "https://"+host) || (origin == "http://"+host) ||
			(origin == "https://"+r.Host) || (origin == "http://"+r.Host)
		// Some browsers/privacy settings send `Origin: null` on a same-origin form POST. The
		// browser-set (unforgeable by page script) Sec-Fetch-Site header proves it really is
		// same-origin, so accept exactly that case; any other "null" origin stays rejected.
		nullSameOrigin := origin == "null" && strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "same-origin")
		if nullSameOrigin {
			origin = ""
		}
		if origin != "" {
			if !isSameOrigin && !s.allowedOrigins[origin] {
				writeError(w, http.StatusForbidden, "Browser origin is not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-BAP-Admin-Token, Accept, X-Forwarded-Proto")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if s.IsProductionMode() {
			filtered, err := privacy.MinimizeTelemetryRequest(r)
			if err != nil {
				writeError(w, http.StatusBadRequest, "Invalid telemetry payload")
				return
			}
			r = filtered
		}
		// In shared mode serveDurably checks the proof under the lock.
		if !s.shared && !s.requireHostProof(w, r) {
			return
		}
		s.serveFiltered(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.registerControlPlaneRoutes()
	s.registerWriteApprovalRoutes()
	s.registerManagedRoutes()
	s.mux.HandleFunc("/api/v1/admin/showcase/attestation", s.requireAdminAuth(s.handleShowcaseAttestation))
	s.mux.HandleFunc("/api/v1/admin/inspector/data", s.requireAdminAuth(s.handleInspectorData))
	// Public and Agent Endpoints
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/.well-known/jwks.json", s.handleGrantJWKS)
	s.mux.HandleFunc("/api/v1/svid/jwt", s.handleSVIDIssue)
	s.mux.HandleFunc("/.well-known/spiffe-bundle.json", s.handleSVIDBundle)
	s.mux.HandleFunc("/api/v1/auth/jwks", s.handleGrantJWKS)
	s.registerOAuthRoutes()
	s.registerAdminSignIn()
	s.registerMyHistory()
	// BAP-1098: the SIEM export carries every audit event, including full command lines.
	s.mux.HandleFunc("/api/v1/audit/export/siem", s.requireAdminAuth(s.handleExportSIEM))
	s.mux.HandleFunc("/api/v1/agents/pre-register", s.requireAdminAuth(s.handlePreRegister))
	s.mux.HandleFunc("/api/v1/agents/register", s.handleRegisterEdge)
	s.mux.HandleFunc("/api/v1/agents/register-edge", s.handleRegisterEdge)
	s.mux.HandleFunc("/api/v1/agents/verify", s.handleVerifyAgent)
	s.mux.HandleFunc("/api/v1/control/verify", s.handleVerifyAgent)
	s.mux.HandleFunc("/api/v1/agents/deregister", s.handleDeregisterAgent)
	s.mux.HandleFunc("/api/v1/auth/logout", s.handleDeregisterAgent)
	s.mux.HandleFunc("/api/v1/grants/acquire", s.handleAcquireGrant)
	s.mux.HandleFunc("/api/v1/grants/delegate", s.handleDelegateGrant)
	s.mux.HandleFunc("/api/v1/grants/revoke", s.requireAdminAuth(s.handleRevokeGrant))
	s.mux.HandleFunc("/api/v1/instances", s.requireAdminViewer(s.handleListInstances))
	s.mux.HandleFunc("/api/v1/instances/register", s.handleRegisterInstance)
	s.mux.HandleFunc("/api/v1/admin/agent-approvals", s.requireAdminAuth(s.handleAgentApprovals))
	s.mux.HandleFunc("/api/v1/admin/agent-roles", s.requireAdminAuth(s.handleAgentRoles))
	s.mux.HandleFunc("/api/v1/admin/agents/overview", s.requireAdminAuth(s.handleAgentOverview))
	s.mux.HandleFunc("/agents", s.handleAgentDashboard)
	s.mux.HandleFunc("/agents/app.js", s.handleAgentDashboard)
	s.mux.HandleFunc("/api/v1/instances/grants", s.handleInstanceGrant)
	s.mux.HandleFunc("/api/v1/instances/access-requests", s.handleAccessRequest)
	s.mux.HandleFunc("/api/v1/access-requests", s.requireAdminViewer(s.handleListAccess))
	s.mux.HandleFunc("/api/v1/access-requests/", s.requireAdminAuth(s.handleAccessDecision))
	s.mux.HandleFunc("/api/v1/instances/status", s.handleInstanceStatus)
	s.mux.HandleFunc("/api/v1/instances/end", s.handleEndInstance)
	s.mux.HandleFunc("/api/v1/instances/db-certificate", s.handleDatabaseCertificate)
	s.mux.HandleFunc("/api/v1/db/ca", s.handleDatabaseCA)
	s.mux.HandleFunc("/api/v1/db/sessions", s.requireGatewayOrAdmin(s.handleDatabaseSessions))
	s.mux.HandleFunc("/api/v1/instances/revoke", s.requireAdminAuth(s.handleRevokeInstance))
	s.mux.HandleFunc("/api/v1/instances/heartbeat", s.requireSessionIdentity(s.handleHeartbeat))
	s.mux.HandleFunc("/api/v1/control/heartbeat", s.requireSessionIdentity(s.handleHeartbeat))
	s.mux.HandleFunc("/api/v1/agents", s.requireAdminViewer(s.handleListAgents))
	s.mux.HandleFunc("/api/v1/policy/bundle", s.handleGetPolicyBundle)
	s.mux.HandleFunc("/api/v1/policy/sync", s.handlePolicySync)
	s.mux.HandleFunc("/api/v1/policy/pubkey", s.handlePolicyPubKey)
	s.mux.HandleFunc("/api/v1/admin/policy/settings", s.handlePolicySettings)
	s.mux.HandleFunc("/api/v1/admin/policy/rotate-key", s.handlePolicyRotateKey)
	s.mux.HandleFunc("/api/v1/admin/policy/suggestions", s.handlePermissionSuggestions)
	s.mux.HandleFunc("/api/v1/policy/recommendations", s.handleWorkstationRecommendations)
	s.mux.HandleFunc("/api/v1/admin/policy/recommendations", s.handleAdminRecommendations)
	s.mux.HandleFunc("/api/v1/admin/policy/recommendations/", s.handleAdminRecommendations)
	s.mux.HandleFunc("/api/v1/admin/policy/approvals", s.handleAdminApprovals)
	s.mux.HandleFunc("/api/v1/policy/tier", s.handleEnforcementTier)
	s.mux.HandleFunc("/api/v1/control/tier", s.handleEnforcementTier)
	s.mux.HandleFunc("/api/v1/audit/ingest", s.handleAuditIngest)
	s.mux.HandleFunc("/api/v1/audit/events", s.requireAdminViewer(s.handleListAuditEvents))
	s.mux.HandleFunc("/api/v1/sessions/start", s.requireSessionIdentity(s.handleSessionStart))
	s.mux.HandleFunc("/api/v1/sessions/resume", s.handleSessionResume)
	s.mux.HandleFunc("/api/v1/sessions/heartbeat", s.requireSessionIdentity(s.handleHeartbeat))
	s.mux.HandleFunc("/api/v1/sessions/end", s.requireSessionIdentity(s.handleSessionEnd))
	s.mux.HandleFunc("/api/v1/sessions/prompt", s.requireSessionIdentity(s.handleSessionPrompt))
	s.mux.HandleFunc("/api/v1/sessions/response", s.requireSessionIdentity(s.handleSessionResponse))
	s.mux.HandleFunc("/api/v1/sessions/transcript", s.handleSessionTranscript)
	// Complete per-session timeline: admin reads any session, a workstation only its own by id.
	s.mux.HandleFunc("/api/v1/sessions/history", s.handleSessionHistory)
	s.registerAuditSyncRoutes()
	s.mux.HandleFunc("/api/v1/admin/events", s.requireAdminViewer(s.handleMachineEvents))
	// Fleet-wide review across every session: how actions were authorised, by whom, and what may be missed.
	s.mux.HandleFunc("/api/v1/admin/history/review", s.requireAdminViewer(s.handleHistoryReview))
	s.mux.HandleFunc("/api/v1/sessions", s.requireAdminViewer(s.handleListSessions))
	s.mux.HandleFunc("/api/v1/sessions/", s.handleGetSession)
	s.mux.HandleFunc("/api/v1/principals", s.requireAdminViewer(s.handlePrincipals))
	s.mux.HandleFunc("/api/v1/principals/", s.requireAdminViewer(s.handlePrincipalByID))
	s.mux.HandleFunc(envoyCheckPath, s.requireGatewayOrAdmin(s.handleEnvoyExtAuthz))
	s.mux.HandleFunc(envoyCheckPath+"/", s.requireGatewayOrAdmin(s.handleEnvoyExtAuthz))
	s.mux.HandleFunc("/api/v1/financial-records", s.requireGatewayOrAdmin(s.handleFinancialRecords))
	s.mux.HandleFunc("/api/v1/inspector/data", s.requireAdminViewer(s.handleInspectorData))
	s.mux.HandleFunc("/api/v1/control/revocations", s.handleGetRevocations)
	s.mux.HandleFunc("/api/v1/control/chain/verify", s.handleVerifyChain)
	s.mux.HandleFunc("/api/v1/control/sweep", s.handleControlSweep)
	s.mux.HandleFunc("/api/v1/control/quarantine", s.handleControlQuarantine)
	s.mux.HandleFunc("/api/v1/saas/tokens/bind", s.handleBindSaaSToken)
	s.mux.HandleFunc("/api/v1/saas/tokens/verify", s.handleVerifySaaSToken)
	s.mux.HandleFunc("/api/v1/saas/tokens", s.requireAdminViewer(s.handleListSaaSTokens))

	// RFC 8693 OAuth 2.0 Security Token Service & OBO Exchange (BAP-810)
	s.mux.HandleFunc("/api/v1/sts/tokens", s.requireAdminViewer(s.handleSTSInspector))
	s.mux.HandleFunc("/api/v1/sts/inspector", s.requireAdminViewer(s.handleSTSInspector))
	s.mux.HandleFunc("/api/v1/intent/attest", s.handleAttestIntent)
	s.mux.HandleFunc("/api/v1/intent/verify", s.handleVerifyIntent)
	s.mux.HandleFunc("/api/v1/intent/", s.handleGetIntent)
	s.mux.HandleFunc("/api/v1/escalation/request", s.handleEscalationRequest)
	s.mux.HandleFunc("/api/v1/escalation/resolve", s.requireAdminAuth(s.handleEscalationResolve))
	s.mux.HandleFunc("/api/v1/escalation/requests", s.requireAdminAuth(s.handleListEscalations))
	s.mux.HandleFunc("/api/v1/escalation/", s.handleGetEscalation)

	// Zero Standing Privilege (ZSP) Task Grants (BAP-917, BAP-1093)
	s.mux.HandleFunc("/api/v1/zsp/grants/sync", s.handleZSPGrantsSync)
	s.mux.HandleFunc("/api/v1/zsp/grants", s.handleZSPGrants)
	s.mux.HandleFunc("/api/v1/zsp/grants/", s.handleZSPGrantByID)

	// Web Inspector & React Admin Handshake / Login
	s.mux.HandleFunc("/api/v1/auth/inspector-handshake", s.handleInspectorHandshake)
	s.mux.HandleFunc("/api/v1/auth/admin-login", s.handleAdminLogin)
	s.mux.HandleFunc("/api/v1/auth/stream-ticket", s.requireAdminAuth(s.handleStreamTicket))

	// Enterprise Identity Provider Federation & OIDC Device Flow (Epic 25)
	s.mux.HandleFunc("/device", s.handleDevicePortal)
	s.mux.HandleFunc("/device/success", s.handleDeviceSuccess)
	s.mux.HandleFunc("/api/v1/auth/oauth/start", s.handleOAuthStart)
	// Routes that accept an identity on the caller's word, or hand out enrollment codes, need the
	// administrator. Provider callbacks stay open: they accept only what the provider confirms.
	s.mux.HandleFunc("/api/v1/auth/oauth/google-complete", s.requireAdminAuth(s.handleGoogleComplete))
	s.mux.HandleFunc("/api/v1/auth/oauth/github-complete", s.requireAdminAuth(s.handleGitHubComplete))
	s.mux.HandleFunc("/api/v1/auth/callback/google", s.handleGoogleCallback)
	s.mux.HandleFunc("/api/v1/auth/callback/github", s.handleGitHubCallback)
	s.mux.HandleFunc("/api/v1/auth/otc/dev-request", s.requireAdminAuth(s.handleDevOTCRequest))
	s.mux.HandleFunc("/api/v1/auth/oidc/config", s.handleGetOIDCConfig)
	s.mux.HandleFunc("/api/v1/auth/oidc/device-code", s.handleOIDCDeviceCode)
	s.mux.HandleFunc("/api/v1/auth/oidc/device-token", s.handleOIDCDeviceToken)
	s.mux.HandleFunc("/api/v1/auth/oidc/device-verify", s.requireAdminAuth(s.handleOIDCDeviceVerify))

	// Administrative & Mutating Operations (Protected by Admin Token)
	s.mux.HandleFunc("/api/v1/control/kill-switch", s.requireAdminAuth(s.handleKillSwitch))
	s.mux.HandleFunc("/api/v1/control/agent/kill", s.requireAdminAuth(s.handleTargetedKillAgent))
	s.mux.HandleFunc("/api/v1/audit/risky-events", s.requireAdminViewer(s.handleRiskyAuditEvents))
	s.mux.HandleFunc("/api/v1/control/agent/revoke", s.requireAdminAuth(s.handleTargetedKillAgent))
	s.mux.HandleFunc("/api/v1/sessions/revoke", s.requireAdminAuth(s.handleTargetedKillAgent))
	s.mux.HandleFunc("/api/v1/agents/revoke", s.requireAdminAuth(s.handleRevoke))
	s.mux.HandleFunc("/api/v1/apps/revoke", s.requireAdminAuth(s.handleRevokeApp))

	// BAP-450 through BAP-459: Operations & Governance Extension
	s.mux.HandleFunc("/api/v1/governance/proposals", s.handleProposalRoutes)
	s.mux.HandleFunc("/api/v1/governance/proposals/", s.handleProposalRoutes)
	s.mux.HandleFunc("/api/v1/governance/admin/action", s.requireAdminAuth(s.handleAdminAction))
	s.mux.HandleFunc("/api/v1/governance/reconciliation", s.requireAdminAuth(s.handleReconcileOrphans))
	s.mux.HandleFunc("/api/v1/governance/simulate", s.handleSimulateGovernance)
	s.mux.HandleFunc("/api/v1/governance/timeline/", s.requireAdminViewer(s.handleGetTimeline))

	// Epic 10: Dynamic Cedar Policy Authoring & Simulation (BAP-1001, BAP-1002)
	s.mux.HandleFunc("/api/v1/policies/cedar/validate", s.handleValidateCedarPolicy)
	s.mux.HandleFunc("/api/v1/policies/cedar/current", s.handleGetCurrentCedarPolicy)
	s.mux.HandleFunc("/api/v1/policies/cedar/deploy", s.requireAdminAuth(s.handleDeployCedarPolicy))
	s.mux.HandleFunc("/api/v1/policies/cedar/simulate", s.requireAdminAuth(s.handleSimulateCedarPolicy))

	// Epic 14: LLM Prompt Injection & Semantic Heuristic Detection (BAP-1401)
	s.mux.HandleFunc("/api/v1/sessions/prompt/analyze", s.handleAnalyzePrompt)

	// Epic 13: Cloud KMS Audit Notarization & Immutable Cold Storage (BAP-1301, BAP-1302)
	s.mux.HandleFunc("/api/v1/audit/notarize", s.requireAdminAuth(s.handleNotarizeAuditChain))
	s.mux.HandleFunc("/api/v1/audit/notarizations", s.requireAdminAuth(s.handleListNotarizations))
	s.mux.HandleFunc("/api/v1/audit/worm/export", s.requireAdminAuth(s.handleExportWORMArchive))
	s.mux.HandleFunc("/api/v1/audit/worm/manifests", s.requireAdminAuth(s.handleListWORMArchives))

	// Shadow IT & Unmanaged Asset Discovery (Rogue MCP Servers & Environment Variables)
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/scan", s.handleShadowITScan)
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/scan/trigger", s.requireAdminAuth(s.handleShadowITScanTrigger))
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/findings", s.requireAdminAuth(s.handleShadowITFindings))
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/reports", s.requireAdminAuth(s.handleShadowITReports))
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/summary", s.requireAdminAuth(s.handleDiscoverySummary))
	s.mux.HandleFunc("/api/v1/discovery/shadow-it/disposition", s.requireAdminAuth(s.handleDiscoveryDisposition))
	s.mux.HandleFunc("/api/v1/onboarding/probe", s.handleOnboardingProbe)
	s.mux.HandleFunc("/api/v1/pilot/coverage", s.requireAdminAuth(s.handlePilotCoverage))

	// Gateway PEP: Zero-Trust Resource-Side Policy Enforcement & Anti-Spoofing
	s.mux.HandleFunc("/api/v1/pep/status", s.handlePEPStatus)
	s.mux.HandleFunc("/api/v1/pep/simulate", s.handlePEPSimulate)

	// Epic 23: Layered Endpoint Enforcement, MDM Profiles, Biometric Step-Up & Offline Capabilities
	s.mux.HandleFunc("/api/v1/endpoint/layers", s.handleEndpointLayers)
	s.mux.HandleFunc("/api/v1/endpoint/compliance", s.handleEndpointCompliance)
	s.mux.HandleFunc("/api/v1/endpoint/mdm/profile", s.handleEndpointMDMProfile)
	// No biometric signature is verified yet, so a step-up token carries only the administrator's word.
	s.mux.HandleFunc("/api/v1/endpoint/stepup/challenge", s.requireAdminAuth(s.handleEndpointStepUpChallenge))
	s.mux.HandleFunc("/api/v1/endpoint/stepup/verify", s.requireAdminAuth(s.handleEndpointStepUpVerify))
	s.mux.HandleFunc("/api/v1/endpoint/offline/classify", s.handleEndpointOfflineClassify)

	// Epic 28: Canonical Activity Telemetry, Live Stream, Topology & Intent Deviation (BAP-520 - BAP-525)
	s.mux.HandleFunc("/api/activity/live", s.requireAdminViewer(s.handleActivityLive))
	s.mux.HandleFunc("/api/activity/summary", s.requireAdminViewer(s.handleActivitySummary))
	s.mux.HandleFunc("/api/activity/intents", s.requireAdminViewer(s.handleActivityIntents))
	s.mux.HandleFunc("/api/activity/business-units", s.requireAdminViewer(s.handleActivityBusinessUnits))
	s.mux.HandleFunc("/api/activity/topology", s.requireAdminViewer(s.handleActivityTopology))
	s.mux.HandleFunc("/api/activity/stream", s.requireAdminViewer(s.handleActivityStream))
	s.mux.HandleFunc("/api/activity/ingest", s.requireSessionIdentity(s.handleActivityIngest))
	s.mux.HandleFunc("/api/activity/deviation", s.requireAdminViewer(s.handleActivityDeviation))
	s.mux.HandleFunc("/api/activity/categories", s.requireAdminViewer(s.handleActivityCategories))
	s.mux.HandleFunc("/api/activity/lineage", s.requireAdminViewer(s.handleActivityLineage))

	s.mux.HandleFunc("/api/v1/activity/live", s.requireAdminViewer(s.handleActivityLive))
	s.mux.HandleFunc("/api/v1/activity/summary", s.requireAdminViewer(s.handleActivitySummary))
	s.mux.HandleFunc("/api/v1/activity/intents", s.requireAdminViewer(s.handleActivityIntents))
	s.mux.HandleFunc("/api/v1/activity/business-units", s.requireAdminViewer(s.handleActivityBusinessUnits))
	s.mux.HandleFunc("/api/v1/activity/topology", s.requireAdminViewer(s.handleActivityTopology))
	s.mux.HandleFunc("/api/v1/activity/stream", s.requireAdminViewer(s.handleActivityStream))
	s.mux.HandleFunc("/api/v1/activity/ingest", s.requireSessionIdentity(s.handleActivityIngest))
	s.mux.HandleFunc("/api/v1/activity/deviation", s.requireAdminViewer(s.handleActivityDeviation))
	s.mux.HandleFunc("/api/v1/activity/categories", s.requireAdminViewer(s.handleActivityCategories))
	s.mux.HandleFunc("/api/v1/activity/lineage", s.requireAdminViewer(s.handleActivityLineage))
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-BAP-Server-Version", version.Version)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	resp := map[string]string{
		"status":  "ok",
		"service": "ltd-service-control-plane",
		"version": version.Version,
		// Short commit baked in at build time, so an operator can tell which build is serving traffic.
		"git_commit": version.GitCommit,
	}
	if s.minEdgeVersion != "" {
		resp["min_edge_version"] = s.minEdgeVersion
	}
	writeJSON(w, http.StatusOK, resp)
}

// BAP-722: handleExportSIEM exports security events formatted for SOC/SIEM consumption
func (s *Server) handleExportSIEM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if s.siemExporter == nil {
		writeError(w, http.StatusInternalServerError, "SIEM exporter not initialized")
		return
	}
	format := r.URL.Query().Get("format")
	if strings.ToLower(format) == "cef" {
		cefList := s.siemExporter.ExportAllAsCEF()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(strings.Join(cefList, "\n")))
		return
	}
	data, err := s.siemExporter.ExportJSON()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to export SIEM events: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

func (s *Server) handlePreRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit
	var req types.PreRegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	if strings.TrimSpace(req.AppID) == "" || strings.TrimSpace(req.AgentName) == "" {
		writeError(w, http.StatusBadRequest, "app_id and agent_name are required")
		return
	}

	agent, err := s.registry.PreRegister(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to register agent: "+err.Error())
		return
	}

	ttl := 15 * time.Minute
	if req.TTLMins > 0 {
		ttl = time.Duration(req.TTLMins) * time.Minute
	}

	code, expiresAt, err := s.otcStore.Generate(agent.AgentID, ttl, req.MaxInstances)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate one-time code: "+err.Error())
		return
	}

	resp := types.PreRegisterResponse{
		AgentID:      agent.AgentID,
		Code:         code,
		ExpiresAt:    expiresAt,
		MaxInstances: req.MaxInstances,
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleRegisterEdge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.RegisterEdgeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		writeError(w, http.StatusBadRequest, "one_time_code is required")
		return
	}
	// Before the code is spent, so a refusal here does not cost the admin a code.
	if reason := s.hostNetworkRefusal(r); reason != "" {
		writeError(w, http.StatusForbidden, reason)
		return
	}

	// Version compatibility gate
	if s.minEdgeVersion != "" {
		if req.AgentVersion == "" || version.Compare(req.AgentVersion, s.minEdgeVersion) < 0 {
			w.Header().Set("X-BAP-Min-Edge-Version", s.minEdgeVersion)
			writeJSON(w, http.StatusUpgradeRequired, map[string]any{
				"error":            "Upgrade required",
				"directive":        "UPGRADE_REQUIRED",
				"agent_version":    req.AgentVersion,
				"min_edge_version": s.minEdgeVersion,
				"server_version":   version.Version,
				"message":          fmt.Sprintf("Your bapedge version (%s) is outdated and incompatible. Minimum required version is %s.", req.AgentVersion, s.minEdgeVersion),
			})
			return
		}
	}

	// 1. Consume OTC (single-use validation)
	agentID, err := s.otcStore.Consume(code)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Enrollment failed: "+err.Error())
		return
	}

	// 2. Fetch registered agent definition
	agent, err := s.registry.Get(agentID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Registered agent not found: "+err.Error())
		return
	}

	// 3. Binary Attestation
	imageErr := attestation.VerifyBinaryImage(agent, req.BinaryHash)
	s.recordImageAttestation(agent, "", imageErr)
	if err := imageErr; err != nil {
		writeError(w, http.StatusForbidden, "Binary image attestation failed: "+err.Error())
		return
	}

	// 4. Enroll agent in registry with version tracking
	enrolled, err := s.registry.EnrollWithVersion(agentID, req.BinaryHash, req.PublicKey, req.Hostname, req.OS, req.Arch, req.InstanceID, req.AgentVersion, req.ProtocolVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Enrollment error: "+err.Error())
		return
	}

	// 4a. Standardize workstation naming convention matching OIDC: <email> @ <hostname> (<DeviceType> Workstation)
	if enrolled.AgentName == "" || strings.Contains(enrolled.AgentName, "(Dev Mode)") || !strings.Contains(enrolled.AgentName, "@") {
		email := enrolled.UserEmail
		if email == "" {
			email = enrolled.OwnerEmail
		}
		if email == "" {
			email = "developer@internal.local"
		}
		host := req.Hostname
		if host == "" {
			host = enrolled.Hostname
		}
		if host == "" {
			host = "workstation"
		}
		devType := enrolled.DeviceType
		if devType == "" {
			if strings.EqualFold(req.OS, "linux") || strings.EqualFold(enrolled.OS, "linux") {
				devType = "server"
			} else {
				devType = "desktop"
			}
		}
		devTitle := "Desktop"
		if strings.EqualFold(devType, "server") {
			devTitle = "Server"
		} else if strings.EqualFold(devType, "laptop") {
			devTitle = "Laptop"
		}
		enrolled.AgentName = fmt.Sprintf("%s @ %s (%s Workstation)", email, host, devTitle)
	}

	// 4b. Clear prior logout / revoked status on session store for re-enrolling workstation
	if s.sessionStore != nil {
		_ = s.sessionStore.ClearWorkstationLogout(enrolled.AgentID, enrolled.InstanceID)
		_, _ = s.sessionStore.RestoreTarget(enrolled.AgentID)
		if enrolled.InstanceID != "" {
			_, _ = s.sessionStore.RestoreTarget(enrolled.InstanceID)
		}
	}

	if enrolled.UserEmail == "" {
		enrolled.UserEmail = enrolled.OwnerEmail
	}

	// 5. Issue initial session token
	sessionToken, _, _ := s.minter.Mint(enrolled, req.BinaryHash, nil)

	userEmail := enrolled.UserEmail

	resp := types.RegisterEdgeResponse{
		AgentID:                  enrolled.AgentID,
		AppID:                    enrolled.AppID,
		InstanceID:               enrolled.InstanceID,
		SPIFFEID:                 enrolled.SPIFFEID,
		Status:                   string(enrolled.Status),
		UserEmail:                userEmail,
		ServerTime:               time.Now(),
		SessionToken:             sessionToken,
		ServerVersion:            version.Version,
		MinSupportedAgentVersion: s.minEdgeVersion,
		PolicyEnrollment:         s.policyEnrollment(enrolled.InstanceID, req.AssetID),
	}
	s.events.add("register", enrolled.InstanceID, "registered by "+userEmail)
	writeJSON(w, http.StatusOK, resp)
}

// policyEnrollment binds the machine's asset id to the just-authenticated workstation identity
// (OTC register or OIDC login) and returns the signed-policy trust anchor for the client to pin.
func (s *Server) policyEnrollment(instanceID, reportedAssetID string) types.PolicyEnrollment {
	out := types.PolicyEnrollment{}
	if instanceID == "" {
		return out
	}
	if a := strings.TrimSpace(reportedAssetID); a != "" && !validAssetID(a) {
		reportedAssetID = "" // hostile or malformed: fall back to the derived id
	}
	out.PolicyAssetID = s.policyStore.BindEnrolledAsset(instanceID, reportedAssetID)
	if sg := s.policyStore.Signer(); sg != nil {
		out.PolicyKeyID = sg.KeyID()
		out.PolicyPublicKey = sg.PublicKeyB64()
	}
	return out
}

// handleVerifyAgent validates active registration status and token validity for a given agent or instance.
func (s *Server) handleVerifyAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	token := ""
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimPrefix(authHeader, "Bearer ")
	}

	var tokenClaims *authz.GrantClaims
	var tokenErr error
	if token != "" {
		tokenClaims, tokenErr = s.minter.Verify(token)
	}

	if agentID == "" && tokenClaims != nil {
		agentID = tokenClaims.AgentID
		if agentID == "" {
			agentID = tokenClaims.Sub
		}
	}

	if agentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"valid":  false,
			"status": "missing_parameter",
			"error":  "agent_id query parameter or valid Bearer token is required",
		})
		return
	}

	agent, err := s.registry.Get(agentID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"valid":    false,
			"status":   "not_found",
			"agent_id": agentID,
			"error":    "Agent not found in registry (Central Control Plane restarted or database reset)",
		})
		return
	}

	if token != "" && tokenErr != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"valid":    false,
			"status":   "token_invalid",
			"agent_id": agentID,
			"error":    "Enrollment token rejected (signing key changed after server redeploy or token expired): " + tokenErr.Error(),
		})
		return
	}

	// The person and machine behind an agent are shown only to its own workstation and to the
	// administrator. Anyone else learns whether the enrollment is good.
	detailed := s.isAdminViewer(r) || (tokenClaims != nil && authz.IsWorkstationCredential(tokenClaims) &&
		(tokenClaims.AgentID == agent.AgentID || (agent.InstanceID != "" && tokenClaims.InstanceID == agent.InstanceID)))
	reply := func(body map[string]any) {
		if !detailed {
			for _, key := range []string{"agent_name", "hostname", "auth_mode", "user_email", "instance_id"} {
				delete(body, key)
			}
		}
		writeJSON(w, http.StatusOK, body)
	}

	if agent.Status == types.StatusRevoked || agent.Status == types.StatusDeregistered {
		reply(map[string]any{
			"valid":      false,
			"status":     string(agent.Status),
			"agent_id":   agent.AgentID,
			"agent_name": agent.AgentName,
			"hostname":   agent.Hostname,
			"auth_mode":  agent.AuthMode,
			"error":      fmt.Sprintf("Agent is marked %s on control plane", agent.Status),
		})
		return
	}

	isQuarantined := (agent.Status == types.StatusQuarantined) || s.registry.WorkstationBlocked(agent.InstanceID, agent.AppID, false)
	if isQuarantined {
		reply(map[string]any{
			"valid":      false,
			"status":     "quarantined",
			"agent_id":   agent.AgentID,
			"agent_name": agent.AgentName,
			"hostname":   agent.Hostname,
			"auth_mode":  agent.AuthMode,
			"error":      "Workstation frozen or quarantined by administrator",
		})
		return
	}

	reply(map[string]any{
		"valid":          true,
		"status":         string(agent.Status),
		"agent_id":       agent.AgentID,
		"agent_name":     agent.AgentName,
		"hostname":       agent.Hostname,
		"auth_mode":      agent.AuthMode,
		"user_email":     agent.UserEmail,
		"instance_id":    agent.InstanceID,
		"server_version": version.Version,
	})
}

// handleDevOTCRequest allows developers in dev mode to generate an OTC token instantly.
// In production mode, this endpoint is strictly disabled (HTTP 403) to enforce out-of-band admin OTC or MFA OIDC login.
func (s *Server) handleDevOTCRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if s.IsProductionMode() {
		writeError(w, http.StatusForbidden, "OTC self-service generation is disabled in production mode. In production, OTC tokens require out-of-band administrator provisioning via /api/v1/agents/pre-register (protected by admin credential) or use enterprise OIDC login ('bapedge login')")
		return
	}

	var req types.DevOTCRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	devType := strings.ToLower(strings.TrimSpace(req.DeviceType))
	if devType == "" {
		if strings.EqualFold(req.OS, "linux") {
			devType = "server"
		} else {
			devType = "desktop"
		}
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = "workstation"
	}

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = "workstation-" + devType
	}
	ownerEmail := strings.TrimSpace(req.OwnerEmail)
	if ownerEmail == "" {
		ownerEmail = "developer@internal.local"
	}

	devTitle := "Desktop"
	if devType == "server" {
		devTitle = "Server"
	} else if devType == "laptop" {
		devTitle = "Laptop"
	}

	agentName := strings.TrimSpace(req.AgentName)
	if agentName == "" || agentName == "Developer Workstation (Dev Mode)" || agentName == "Developer Laptop" {
		agentName = fmt.Sprintf("%s @ %s (%s Workstation)", ownerEmail, hostname, devTitle)
	}

	preReq := types.PreRegisterRequest{
		AppID:           appID,
		OwnerEmail:      ownerEmail,
		AgentName:       agentName,
		EnvProfile:      types.ProfileDev,
		PermittedScopes: []string{"*"},
		TTLMins:         60,
		MaxInstances:    10,
	}

	agent, err := s.registry.PreRegister(preReq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to create dev agent: "+err.Error())
		return
	}

	code, expiresAt, err := s.otcStore.Generate(agent.AgentID, 60*time.Minute, 10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate OTC: "+err.Error())
		return
	}

	resp := types.DevOTCResponse{
		AgentID:   agent.AgentID,
		Code:      code,
		ExpiresAt: expiresAt,
		Mode:      "development",
	}
	writeJSON(w, http.StatusCreated, resp)
}

// handleGetOIDCConfig exposes public OIDC discovery parameters to connecting edge daemons and CLI tools.
func (s *Server) handleGetOIDCConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.GetOIDCConfig()
	cfg.ClientSecret = "" // security invariant: never expose client secret
	writeJSON(w, http.StatusOK, cfg)
}

// handleOIDCDeviceCode initiates the RFC 8628 OAuth 2.0 / OIDC Device Authorization Flow.
func (s *Server) handleOIDCDeviceCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req types.OIDCDeviceCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	if req.PublicKey != "" && authz.PresenterJKT(req.PublicKey) == "" {
		writeError(w, http.StatusBadRequest, "public_key must be a standard base64 raw Ed25519 public key")
		return
	}

	oidcCfg := s.GetOIDCConfig()

	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" {
		if oidcCfg.Provider != "" {
			provider = strings.ToLower(oidcCfg.Provider)
		} else {
			provider = "entra"
		}
	}

	// 1. High-entropy unguessable device_code (32 hex bytes)
	devBytes := make([]byte, 32)
	rand.Read(devBytes)
	deviceCode := hex.EncodeToString(devBytes)

	// 2. User-friendly verification code (e.g. WDJB-MJHT)
	codeChars := "BCDFGHJKLMNPQRSTVWXYZ23456789"
	var userCodeBuilder strings.Builder
	for i := 0; i < 8; i++ {
		if i == 4 {
			userCodeBuilder.WriteString("-")
		}
		b := make([]byte, 1)
		rand.Read(b)
		userCodeBuilder.WriteByte(codeChars[int(b[0])%len(codeChars)])
	}
	userCode := userCodeBuilder.String()

	expiresIn := 600 // 10 minutes
	expiresAt := time.Now().Add(time.Duration(expiresIn) * time.Second)

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8080"
	}

	verificationURI := fmt.Sprintf("%s://%s/device", scheme, host)
	if oidcCfg.VerificationURI != "" {
		verificationURI = oidcCfg.VerificationURI
	} else if oidcCfg.ClientID != "" && oidcCfg.IssuerURL != "" {
		if provider == "entra" {
			verificationURI = "https://login.microsoftonline.com/common/oauth2/deviceauth"
		} else if provider == "okta" {
			verificationURI = "https://auth.corp.okta.com/device"
		}
	} else if provider == "github" || provider == "google" {
		verificationURI = fmt.Sprintf("%s://%s/device", scheme, host)
	}

	completeURI := fmt.Sprintf("%s://%s/device?user_code=%s", scheme, host, userCode)

	ipAddr := req.IPAddress
	if ipAddr == "" {
		ipAddr = r.RemoteAddr
		if host, _, err := net.SplitHostPort(ipAddr); err == nil {
			ipAddr = host
		}
	}
	devType := strings.ToLower(strings.TrimSpace(req.DeviceType))
	if devType == "" {
		devType = "laptop"
	}
	osName := strings.ToLower(strings.TrimSpace(req.OS))
	if osName == "" {
		osName = "windows"
	}
	archName := strings.ToLower(strings.TrimSpace(req.Arch))
	if archName == "" {
		archName = "amd64"
	}

	session := &deviceAuthSession{
		DeviceCode: deviceCode,
		UserCode:   userCode,
		ExpiresAt:  expiresAt,
		Interval:   1,
		Status:     "pending",
		Provider:   provider,
		ClientID:   req.ClientID,
		Hostname:   req.Hostname,
		BinaryHash: req.BinaryHash,
		PublicKey:  strings.TrimSpace(req.PublicKey),
		AppID:      req.AppID,
		DeviceType: devType,
		OS:         osName,
		Arch:       archName,
		IPAddress:  ipAddr,
	}

	s.deviceSessionsMu.Lock()
	s.pruneDeviceSessionsLocked(time.Now())
	s.deviceSessions[deviceCode] = session
	s.deviceUserCodes[userCode] = session
	s.deviceSessionsMu.Unlock()

	resp := types.OIDCDeviceCodeResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verificationURI,
		VerificationURIComplete: completeURI,
		ExpiresIn:               expiresIn,
		Interval:                1,
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleOIDCDeviceToken polls for token issuance per RFC 8628 section 3.5.
func (s *Server) handleOIDCDeviceToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if reason := s.hostNetworkRefusal(r); reason != "" {
		writeError(w, http.StatusForbidden, reason)
		return
	}

	var req types.OIDCDeviceTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	s.deviceSessionsMu.RLock()
	session, exists := s.deviceSessions[req.DeviceCode]
	s.deviceSessionsMu.RUnlock()

	if !exists {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "Unknown or invalid device_code",
		})
		return
	}

	if time.Now().After(session.ExpiresAt) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "expired_token",
			"error_description": "The device authorization has expired.",
		})
		return
	}

	if session.Status == "pending" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "authorization_pending",
			"error_description": "The authorization request is still pending user approval.",
		})
		return
	}

	if session.Status != "authorized" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "access_denied",
			"error_description": "The authorization request was rejected.",
		})
		return
	}

	resp := types.OIDCDeviceTokenResponse{
		Status:       "authorized",
		IDToken:      session.SessionToken,
		AccessToken:  session.SessionToken,
		UserEmail:    session.UserEmail,
		Department:   session.Department,
		Groups:       session.Groups,
		AgentID:      session.AgentID,
		AppID:        session.AppID,
		InstanceID:   session.InstanceID,
		SessionToken: session.SessionToken,
		ExpiresIn:    int(time.Until(session.ExpiresAt).Seconds()),
		Provider:     session.Provider,
	}
	resp.PolicyEnrollment = s.policyEnrollment(session.InstanceID, req.AssetID)
	s.events.add("register", session.InstanceID, "signed in with "+session.Provider)
	writeJSON(w, http.StatusOK, resp)
}

// handleOIDCDeviceVerify approves a pending device code for the identity the administrator states.
// It verifies no sign-in, so the route requires the administrator.
func (s *Server) handleOIDCDeviceVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req types.OIDCDeviceVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	email := strings.TrimSpace(req.UserEmail)
	if email == "" {
		writeError(w, http.StatusBadRequest, "user_email is required")
		return
	}
	department := strings.TrimSpace(req.Department)
	if department == "" {
		department = "Engineering"
	}
	groups := req.Groups
	if len(groups) == 0 {
		groups = []string{"developers", "ai-assist-users"}
	}
	session, err := s.authorizeDeviceSession(req.UserCode, email, department, req.Provider, groups, "cli:exec", "mcp:access")
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-admin", Executable: "DEVICE_VERIFY", AgentID: session.AgentID, UserEmail: session.UserEmail,
			FullCommand: fmt.Sprintf("device-verify user=%q provider=%q instance=%q", session.UserEmail, session.Provider, session.InstanceID),
			Decision:    "APPROVED",
			Reason:      "Approved with the administrator token; the identity is as that caller stated it",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "authorized", "user_email": session.UserEmail,
		"department": session.Department, "groups": session.Groups,
		"agent_id": session.AgentID, "instance_id": session.InstanceID,
		"provider": session.Provider,
	})
}

// normalizeUserCode normalizes a user verification code for case-insensitive, space-resilient matching.
func normalizeUserCode(c string) string {
	s := strings.ToUpper(strings.TrimSpace(c))
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// authorizeDeviceSession performs the atomic registration and token minting for an approved device code.
func (s *Server) authorizeDeviceSession(userCode, email, dept, provider string, groups []string, scopes ...string) (*deviceAuthSession, error) {
	norm := normalizeUserCode(userCode)
	s.deviceSessionsMu.Lock()
	defer s.deviceSessionsMu.Unlock()
	session, exists := s.deviceUserCodes[norm]
	if !exists {
		// Also try without hyphens
		noHyphen := strings.ReplaceAll(norm, "-", "")
		for k, sess := range s.deviceUserCodes {
			if strings.ReplaceAll(k, "-", "") == noHyphen {
				session = sess
				exists = true
				break
			}
		}
	}

	if !exists {
		return nil, fmt.Errorf("Unknown or invalid user code: %s", userCode)
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, fmt.Errorf("User code %s has expired", userCode)
	}

	if session.Status == "authorized" {
		return session, nil
	}
	if session.Status != "pending" {
		return nil, fmt.Errorf("Device authorization is not pending")
	}

	email = strings.TrimSpace(email)
	if email == "" {
		return nil, fmt.Errorf("Device authorization needs an email")
	}

	allowedDomains := s.GetOIDCConfig().AllowedDomains
	if len(allowedDomains) == 0 && s.IsProductionMode() && (strings.EqualFold(provider, "google") || strings.EqualFold(provider, "github")) && os.Getenv("BAP_ALLOW_OPEN_SOCIAL_LOGIN") != "true" {
		return nil, fmt.Errorf("Social login (%s) requires configured allowed_domains in production", provider)
	}
	if len(allowedDomains) > 0 {
		allowed := false
		for _, d := range allowedDomains {
			if strings.HasSuffix(strings.ToLower(email), "@"+strings.ToLower(d)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("Email domain for %q is not authorized by corporate policy (allowed: %v)", email, allowedDomains)
		}
	}

	dept = strings.TrimSpace(dept)
	if dept == "" {
		if strings.EqualFold(provider, "google") || strings.EqualFold(provider, "github") {
			dept = "Beta Community"
		} else {
			dept = "Engineering"
		}
	}
	if len(groups) == 0 {
		groups = []string{"community-developers", "beta-testers"}
	}
	if provider == "" {
		provider = session.Provider
	}
	if provider == "" {
		provider = "google"
	}

	devType := session.DeviceType
	if devType == "" {
		devType = "laptop"
	}
	hostname := session.Hostname
	if hostname == "" {
		hostname = "workstation"
	}

	appID := session.AppID
	if appID == "" {
		appID = "workstation-" + devType
	}

	devTitle := "Laptop"
	if devType == "server" {
		devTitle = "Server"
	} else if devType == "desktop" {
		devTitle = "Desktop"
	}
	agentName := fmt.Sprintf("%s @ %s (%s Workstation)", email, hostname, devTitle)

	if len(scopes) == 0 {
		scopes = []string{"cli:exec", "mcp:access"}
	}
	enrolled, err := s.registry.EnrollWorkstation(types.RegisteredAgent{
		AppID: appID, AgentName: agentName, UserEmail: email,
		Hostname: session.Hostname, OS: session.OS, Arch: session.Arch,
		DeviceType: devType, IPAddress: session.IPAddress,
		EnrolledBinaryHash: session.BinaryHash, PublicKey: session.PublicKey, Department: dept,
		Groups: groups, IdPProvider: provider, PermittedScopes: scopes,
	})
	if err != nil {
		return nil, fmt.Errorf("Enrollment error: %w", err)
	}

	if s.sessionStore != nil {
		if err := s.sessionStore.ClearWorkstationLogout(enrolled.AgentID, enrolled.InstanceID); err != nil {
			return nil, fmt.Errorf("Workstation login recovery error: %w", err)
		}
		_, _ = s.sessionStore.RestoreTarget(enrolled.AgentID)
		if enrolled.InstanceID != "" {
			_, _ = s.sessionStore.RestoreTarget(enrolled.InstanceID)
		}
	}
	sessionToken, _, err := s.minter.Mint(enrolled, session.BinaryHash, nil)
	if err != nil {
		return nil, fmt.Errorf("Session token error: %w", err)
	}

	session.Status = "authorized"
	session.UserEmail = email
	session.Department = dept
	session.Groups = groups
	session.AgentID = enrolled.AgentID
	session.AppID = enrolled.AppID
	session.InstanceID = enrolled.InstanceID
	session.SPIFFEID = enrolled.SPIFFEID
	session.SessionToken = sessionToken
	session.Provider = provider

	return session, nil
}

// handleDevicePortal renders the free community & beta device authorization landing page with redirect support.
func (s *Server) handleDevicePortal(w http.ResponseWriter, r *http.Request) {
	userCode := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("user_code")))
	confirmToken := deviceConfirmToken(w, r)
	htmlTmpl := `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>BAP Zero-Trust Device Authorization</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 32px; max-width: 440px; width: 100%%; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); }
    h1 { font-size: 20px; margin: 0 0 8px 0; color: #38bdf8; display: flex; align-items: center; gap: 8px; }
    p { font-size: 14px; color: #94a3b8; line-height: 1.5; margin: 0 0 20px 0; }
    .badge { display: inline-block; padding: 3px 10px; border-radius: 4px; font-size: 11px; font-weight: bold; background: #0369a1; color: #e0f2fe; margin-bottom: 12px; text-transform: uppercase; }
    label { font-size: 12px; font-weight: 600; text-transform: uppercase; color: #94a3b8; display: block; margin-bottom: 6px; }
    .code-box { font-family: monospace; font-size: 22px; font-weight: bold; letter-spacing: 4px; text-align: center; width: 100%%; box-sizing: border-box; padding: 12px; background: #0f172a; border: 1px solid #475569; border-radius: 8px; color: #38bdf8; margin-bottom: 20px; }
    .btn { display: flex; align-items: center; justify-content: center; gap: 12px; width: 100%%; box-sizing: border-box; padding: 12px 16px; border-radius: 8px; font-size: 14px; font-weight: 600; text-decoration: none; cursor: pointer; transition: all 0.2s; margin-bottom: 12px; border: none; }
    .btn-google { background: #ffffff; color: #1f2937; border: 1px solid #d1d5db; }
    .btn-google:hover { background: #f3f4f6; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.2); }
    .btn-github { background: #24292f; color: #ffffff; border: 1px solid #4b5563; }
    .btn-github:hover { background: #1b1f24; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.2); }
    .btn-email { background: #2563eb; color: #ffffff; margin-top: 8px; }
    .btn-email:hover { background: #1d4ed8; }
    .divider { display: flex; align-items: center; text-align: center; margin: 20px 0; color: #64748b; font-size: 12px; font-weight: 600; text-transform: uppercase; }
    .divider::before, .divider::after { content: ''; flex: 1; border-bottom: 1px solid #334155; }
    .divider::before { margin-right: 12px; }
    .divider::after { margin-left: 12px; }
    input[type="email"], input[type="text"] { width: 100%%; box-sizing: border-box; padding: 10px 12px; background: #0f172a; border: 1px solid #475569; border-radius: 6px; color: #fff; font-size: 14px; }
    input:focus { outline: none; border-color: #38bdf8; }
    .footer { margin-top: 24px; font-size: 12px; color: #64748b; text-align: center; border-top: 1px solid #334155; padding-top: 16px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Community & Beta Access</div>
    <h1>🛡️ BAP Device Authorization</h1>
    <p>Authorize your local developer agent session running under BAP Zero-Trust Governance.</p>

    <label for="codeDisplay">Verification Code</label>
    <input type="text" id="codeDisplay" class="code-box" value="{{USER_CODE}}" placeholder="XXXX-XXXX" />

    <label style="display:flex;align-items:center;gap:8px;font-size:13px;color:#cbd5e1;margin-bottom:16px;text-align:left;cursor:pointer;">
      <input type="checkbox" id="confirmOwnDevice" />
      <span>I initiated this sign-in from my own workstation (do not approve forwarded links).</span>
    </label>

    <a id="googleLink" href="/api/v1/auth/oauth/start?provider=google&user_code={{USER_CODE}}" class="btn btn-google" onclick="return ensureConfirmed();">
      <svg width="18" height="18" viewBox="0 0 18 18"><path fill="#4285F4" d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.717v2.258h2.908c1.702-1.567 2.684-3.874 2.684-6.616z"/><path fill="#34A853" d="M9 18c2.43 0 4.467-.806 5.956-2.184l-2.908-2.258c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332C2.438 15.983 5.482 18 9 18z"/><path fill="#FBBC05" d="M3.964 10.707c-.18-.54-.282-1.117-.282-1.707s.102-1.167.282-1.707V4.961H.957C.347 6.175 0 7.55 0 9s.347 2.825.957 4.039l3.007-2.332z"/><path fill="#EA4335" d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0 5.482 0 2.438 2.017.957 4.961L3.964 7.293C4.672 5.166 6.656 3.58 9 3.58z"/></svg>
      Sign in with Google
    </a>

    <a id="githubLink" href="/api/v1/auth/oauth/start?provider=github&user_code={{USER_CODE}}" class="btn btn-github" onclick="return ensureConfirmed();">
      <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>
      Sign in with GitHub
    </a>

    <div class="footer">
      Free community access for beta testers.<br/>Enterprise organizations connect with Microsoft Entra ID or Okta.
    </div>
  </div>

  <script>
    const codeInput = document.getElementById('codeDisplay');
    const confirmBox = document.getElementById('confirmOwnDevice');
    const googleLink = document.getElementById('googleLink');
    const githubLink = document.getElementById('githubLink');

    function updateLinks() {
      const code = encodeURIComponent(codeInput.value.trim().toUpperCase());
      const c = confirmBox.checked ? '&confirm={{CONFIRM_TOKEN}}' : '';
      googleLink.href = '/api/v1/auth/oauth/start?provider=google&user_code=' + code + c;
      githubLink.href = '/api/v1/auth/oauth/start?provider=github&user_code=' + code + c;
    }

    function ensureConfirmed() {
      if (!confirmBox.checked) {
        alert('Please confirm that you initiated this sign-in from your own workstation.');
        return false;
      }
      updateLinks();
      return true;
    }

    codeInput.addEventListener('input', updateLinks);
    confirmBox.addEventListener('change', updateLinks);
  </script>
</body>
</html>`
	page := strings.ReplaceAll(htmlTmpl, "{{USER_CODE}}", html.EscapeString(userCode))
	page = strings.ReplaceAll(page, "{{CONFIRM_TOKEN}}", confirmToken)
	page = strings.ReplaceAll(page, "100%%", "100%")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(page))
}

// handleOAuthStart initiates redirect to Google/GitHub OAuth or interactive prompt.
func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	userCode := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("user_code")))
	if userCode == "" {
		http.Redirect(w, r, "/device", http.StatusSeeOther)
		return
	}
	// Prevent a forwarded sign-in link from silently enrolling another person's machine without
	// showing the device confirmation page first. Only that page, in this browser, knows the value.
	if !deviceConfirmed(r) {
		http.Redirect(w, r, fmt.Sprintf("/device?user_code=%s", url.QueryEscape(userCode)), http.StatusSeeOther)
		return
	}

	scheme := "https"
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8080"
	}

	if provider == "google" {
		googleClientID := strings.TrimSpace(os.Getenv("BAP_GOOGLE_CLIENT_ID"))
		if googleClientID == "" {
			googleClientID = strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID"))
		}
		if googleClientID != "" {
			redirectURI := fmt.Sprintf("%s://%s/api/v1/auth/callback/google", scheme, host)
			authURL := fmt.Sprintf("https://accounts.google.com/o/oauth2/v2/auth?client_id=%s&redirect_uri=%s&response_type=code&scope=openid%%20profile%%20email&state=%s",
				url.QueryEscape(googleClientID),
				url.QueryEscape(redirectURI),
				url.QueryEscape(deviceState(r, userCode)))
			http.Redirect(w, r, authURL, http.StatusFound)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "Google sign-in is not configured on this control plane")
		return
	}

	if provider == "github" {
		githubClientID := strings.TrimSpace(os.Getenv("BAP_GITHUB_CLIENT_ID"))
		if githubClientID == "" {
			githubClientID = strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID"))
		}
		if githubClientID != "" {
			redirectURI := fmt.Sprintf("%s://%s/api/v1/auth/callback/github", scheme, host)
			authURL := fmt.Sprintf("https://github.com/login/oauth/authorize?client_id=%s&redirect_uri=%s&scope=user:email&state=%s",
				url.QueryEscape(githubClientID),
				url.QueryEscape(redirectURI),
				url.QueryEscape(deviceState(r, userCode)))
			http.Redirect(w, r, authURL, http.StatusFound)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "GitHub sign-in is not configured on this control plane")
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/device?user_code=%s", url.QueryEscape(userCode)), http.StatusSeeOther)
}

// handleGoogleComplete processes form submission for Google authentication.
func (s *Server) handleGoogleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/device", http.StatusSeeOther)
		return
	}
	// This form accepts whatever email the caller types, which proves nothing about identity.
	if s.IsProductionMode() && !isLoopbackAddress(r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "Self-asserted sign-in is disabled in production; use the enterprise OIDC device flow")
		return
	}
	_ = r.ParseForm()
	userCode := r.FormValue("user_code")
	email := r.FormValue("email")
	provider := r.FormValue("provider")
	if provider == "" {
		provider = "google"
	}

	session, err := s.authorizeDeviceSession(userCode, email, "Beta Community", provider, []string{"community-developers", "beta-testers"})
	if err != nil {
		http.Error(w, "Authorization failed: "+err.Error(), http.StatusBadRequest)
		return
	}

	successURL := fmt.Sprintf("/device/success?user_email=%s&provider=%s", url.QueryEscape(session.UserEmail), url.QueryEscape(session.Provider))
	http.Redirect(w, r, successURL, http.StatusSeeOther)
}

// handleGitHubComplete processes form submission for GitHub authentication.
func (s *Server) handleGitHubComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/device", http.StatusSeeOther)
		return
	}
	// This form accepts whatever email the caller types, which proves nothing about identity.
	if s.IsProductionMode() && !isLoopbackAddress(r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "Self-asserted sign-in is disabled in production; use the enterprise OIDC device flow")
		return
	}
	_ = r.ParseForm()
	userCode := r.FormValue("user_code")
	email := r.FormValue("email")

	session, err := s.authorizeDeviceSession(userCode, email, "Beta Community", "github", []string{"community-developers", "beta-testers"})
	if err != nil {
		http.Error(w, "Authorization failed: "+err.Error(), http.StatusBadRequest)
		return
	}

	successURL := fmt.Sprintf("/device/success?user_email=%s&provider=github", url.QueryEscape(session.UserEmail))
	http.Redirect(w, r, successURL, http.StatusSeeOther)
}

// handleGoogleCallback handles the redirect callback from accounts.google.com.
func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Query().Get("state"), adminStatePrefix) {
		email, _ := r.Context().Value(providerEmailKey{}).(string)
		s.finishAdminSignIn(w, r, email, "google", nil)
		return
	}
	if strings.HasPrefix(r.URL.Query().Get("state"), myStatePrefix) {
		email, _ := r.Context().Value(providerEmailKey{}).(string)
		s.finishMySignIn(w, r, email, "google")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		http.Redirect(w, r, "/device", http.StatusSeeOther)
		return
	}
	userCode, bound := deviceStateCode(r)
	if !bound {
		writeError(w, http.StatusForbidden, "Confirm the code at /device in this browser, then sign in")
		return
	}

	email, _ := r.Context().Value(providerEmailKey{}).(string)

	// An identity the provider did not confirm is never accepted, in any mode.
	if email == "" {
		writeError(w, http.StatusForbidden, "Google identity could not be verified")
		return
	}

	session, err := s.authorizeDeviceSession(userCode, email, "Beta Community", "google", []string{"community-developers", "beta-testers"})
	if err != nil {
		http.Error(w, "Authorization error: "+err.Error(), http.StatusBadRequest)
		return
	}

	successURL := fmt.Sprintf("/device/success?user_email=%s&provider=google", url.QueryEscape(session.UserEmail))
	http.Redirect(w, r, successURL, http.StatusSeeOther)
}

// handleGitHubCallback handles the redirect callback from github.com.
func (s *Server) handleGitHubCallback(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Query().Get("state"), adminStatePrefix) {
		email, _ := r.Context().Value(providerEmailKey{}).(string)
		s.finishAdminSignIn(w, r, email, "github", nil)
		return
	}
	if strings.HasPrefix(r.URL.Query().Get("state"), myStatePrefix) {
		email, _ := r.Context().Value(providerEmailKey{}).(string)
		s.finishMySignIn(w, r, email, "github")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		http.Redirect(w, r, "/device", http.StatusSeeOther)
		return
	}
	userCode, bound := deviceStateCode(r)
	if !bound {
		writeError(w, http.StatusForbidden, "Confirm the code at /device in this browser, then sign in")
		return
	}

	email, _ := r.Context().Value(providerEmailKey{}).(string)

	if email == "" {
		writeError(w, http.StatusForbidden, "GitHub identity could not be verified")
		return
	}

	session, err := s.authorizeDeviceSession(userCode, email, "Beta Community", "github", []string{"community-developers", "beta-testers"})
	if err != nil {
		http.Error(w, "Authorization error: "+err.Error(), http.StatusBadRequest)
		return
	}

	successURL := fmt.Sprintf("/device/success?user_email=%s&provider=github", url.QueryEscape(session.UserEmail))
	http.Redirect(w, r, successURL, http.StatusSeeOther)
}

// handleDeviceSuccess renders the clean authorization success confirmation screen.
func (s *Server) handleDeviceSuccess(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("user_email")
	providerParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if email == "" {
		email = "developer@gmail.com"
	}
	provider := "Google Identity"
	if strings.EqualFold(providerParam, "github") {
		provider = "GitHub Developer Identity"
	} else if strings.EqualFold(providerParam, "google") {
		provider = "Google Identity"
	} else if strings.EqualFold(providerParam, "entra") {
		provider = "Microsoft Entra ID"
	} else if strings.EqualFold(providerParam, "okta") {
		provider = "Okta Workforce Identity"
	} else if providerParam != "" {
		provider = providerParam
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>BAP Authorization Success</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
    .card { background: #1e293b; border: 1px solid #10b981; border-radius: 14px; padding: 36px; max-width: 440px; width: 100%%; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); text-align: center; }
    .icon { width: 56px; height: 56px; background: #064e3b; color: #34d399; border-radius: 50%%; display: flex; align-items: center; justify-content: center; font-size: 28px; margin: 0 auto 16px auto; }
    h1 { font-size: 22px; color: #34d399; margin: 0 0 8px 0; }
    p { font-size: 14px; color: #94a3b8; line-height: 1.5; margin: 0 0 20px 0; }
    .info-box { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 14px; text-align: left; font-size: 13px; font-family: monospace; color: #38bdf8; margin-bottom: 24px; word-break: break-all; }
    .terminal-tip { background: #022c22; border: 1px solid #059669; border-radius: 8px; padding: 12px; font-size: 13px; color: #6ee7b7; font-weight: 500; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">✓</div>
    <h1>Session Authorized!</h1>
    <p>Your local AI coding agent session is now cryptographically bound and active.</p>
    <div class="info-box">
      <strong>Identity:</strong> %s<br/>
      <strong>Provider:</strong> %s<br/>
      <strong>Governance:</strong> Cedar Invariants Active
    </div>
    <div class="terminal-tip">
      👉 You can now close this window and return to your terminal.
    </div>
  </div>
</body>
</html>`, html.EscapeString(email), html.EscapeString(provider))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(html))
}

func (s *Server) handleAcquireGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.AcquireGrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	agent, err := s.registry.Get(req.AgentID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Agent not found in registry")
		return
	}

	if agent.Status == types.StatusQuarantined {
		writeError(w, http.StatusForbidden, "EndpointQuarantined: device quarantined due to missing heartbeats or hook tampering")
		return
	}
	if agent.RecoveryOnly {
		writeError(w, http.StatusForbidden, "Reporting identity recovered; re-enroll before acquiring execution authority")
		return
	}
	if agent.Status != types.StatusActive {
		writeError(w, http.StatusForbidden, fmt.Sprintf("Agent is not active (current status: %s)", agent.Status))
		return
	}

	// A public agent ID and a reported binary hash are not authentication.
	if !s.isAdminCaller(r) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, err := s.minter.Verify(token)
		subject := agent.AgentID
		if agent.SPIFFEID != "" {
			subject = agent.SPIFFEID
		}
		if err != nil || !authz.IsWorkstationCredential(claims) || claims.TokenUse != "workstation" || claims.Sub != subject || claims.AppID != agent.AppID || claims.InstanceID != agent.InstanceID {
			writeError(w, http.StatusUnauthorized, "Enrolled agent bearer credential required")
			return
		}
	}
	resp, status, msg := s.issueGrant(r, agent, req)
	if status != http.StatusOK {
		if msg == "" {
			return
		}
		if strings.HasPrefix(msg, "{") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(msg))
			return
		}
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// issueGrant applies grant policy for an authenticated agent and mints the
// grant. It returns the response, or an HTTP status and message.
func (s *Server) issueGrant(r *http.Request, agent *types.RegisteredAgent, req types.AcquireGrantRequest, mods ...authz.ClaimMod) (types.AcquireGrantResponse, int, string) {
	// Every grant belongs to one agent instance. A grant minted without one would be bound to the
	// workstation's shared proof key, which every process of the same OS user can read, so the issuer
	// does not mint them. Agents get grants as an instance (`bapedge identity run`).
	if len(mods) == 0 {
		return types.AcquireGrantResponse{}, http.StatusForbidden,
			"grants bound to the workstation key are no longer issued: run the agent with `bapedge identity run` and request grants as an instance"
	}
	owner := agent.UserEmail
	if owner == "" {
		owner = agent.OwnerEmail
	}
	if err := s.checkGrantRun(req.SessionID, agent.InstanceID, agent.AppID, owner); err != nil {
		return types.AcquireGrantResponse{}, http.StatusForbidden, err.Error()
	}
	if s.fleetFrozen() {
		s.auditRefusal(layerKillSwitch, "ISSUE_GRANT", "grant for "+agent.AgentID, "Fleet is frozen")
		return types.AcquireGrantResponse{}, http.StatusForbidden, "Fleet is frozen"
	}
	// Verify binary hash hasn't drifted or been modified
	imageErr := attestation.VerifyBinaryImage(agent, req.BinaryHash)
	s.recordImageAttestation(agent, req.SessionID, imageErr)
	if err := imageErr; err != nil {
		return types.AcquireGrantResponse{}, http.StatusForbidden, "Binary image attestation failed on grant request: " + err.Error()
	}

	// Verify attenuation if requested under a parent grant (BAP-532)
	parentToken := req.ParentToken
	if parentToken != "" {
		parentClaims, pErr := s.minter.Verify(parentToken)
		if pErr != nil {
			return types.AcquireGrantResponse{}, http.StatusUnauthorized, "Invalid parent grant token: " + pErr.Error()
		}
		if isRev, reason := s.minter.IsGrantRevoked(parentClaims.GrantID); isRev {
			return types.AcquireGrantResponse{}, http.StatusForbidden, "Parent grant is revoked: " + reason
		}
		if attErr := authz.VerifyAttenuation(parentClaims.Scopes, req.Scopes, parentClaims.Resource, req.Resource, parentClaims.Action, req.Action); attErr != nil {
			s.auditRefusal(layerDelegation, "ISSUE_GRANT", "grant for "+agent.AgentID, attErr.Error())
			raw, _ := json.Marshal(map[string]any{
				"error":   "PrivilegeEscalationBlocked",
				"message": attErr.Error(),
				"status":  "forbidden",
			})
			return types.AcquireGrantResponse{}, http.StatusForbidden, string(raw)
		}
		if req.Audience == "" {
			req.Audience = parentClaims.Aud
		} else if req.Audience != parentClaims.Aud {
			return types.AcquireGrantResponse{}, http.StatusForbidden, "a child grant must have its parent's audience"
		}
	}

	// Mint short-lived Bounded Authority token
	bundle := s.policyStore.GetBundle()
	policyVersion := fmt.Sprintf("v%d-%s", bundle.Version, bundle.Digest)

	// Only the scopes here: the callers ask about the instance's role and rules.
	if layer, reason := s.permissionRefusal(permissionQuery{action: req.Action, resource: req.Resource, scopes: agent.PermittedScopes,
		skipKillSwitch: true, skipRoleTrust: true, skipRules: true}); layer != "" {
		s.auditRefusal(layer, "ISSUE_GRANT", "grant for "+agent.AgentID, reason)
		return types.AcquireGrantResponse{}, http.StatusForbidden, "Failed to mint authority token: " + reason
	}
	token, expiresAt, grantID, err := s.minter.MintGrant(
		agent,
		req.BinaryHash,
		req.Scopes,
		req.SessionID,
		req.Action,
		req.Resource,
		req.Constraints,
		policyVersion,
		req.Audience,
		mods...,
	)
	if err != nil {
		if strings.Contains(err.Error(), "requested scope") {
			s.auditRefusal(layerScopes, "ISSUE_GRANT", "grant for "+agent.AgentID, err.Error())
		}
		return types.AcquireGrantResponse{}, http.StatusForbidden, "Failed to mint authority token: " + err.Error()
	}
	tokenType := "Bearer"
	if issued, err := s.minter.Verify(token); err == nil && issued.CnfJKT != "" {
		tokenType = "DPoP"
	}

	s.registry.RecordGrant(agent.AgentID)

	resp := types.AcquireGrantResponse{
		Token:         token,
		TokenType:     tokenType,
		GrantID:       grantID,
		ExpiresAt:     expiresAt,
		TTLSecs:       int(time.Until(expiresAt).Seconds()),
		Scopes:        agent.PermittedScopes,
		SessionID:     req.SessionID,
		Action:        req.Action,
		Resource:      req.Resource,
		PolicyVersion: policyVersion,
		Constraints:   req.Constraints,
		Audience:      firstNonEmpty(req.Audience, s.minter.DefaultAudience()),
	}
	return resp, http.StatusOK, ""
}

// BAP-532: handleDelegateGrant mints an attenuated child grant from a parent grant
func (s *Server) handleDelegateGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.DelegateGrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request JSON: "+err.Error())
		return
	}

	parentToken := req.ParentToken
	if parentToken == "" {
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			parentToken = strings.TrimSpace(authHeader[7:])
		}
	}
	if parentToken == "" {
		writeError(w, http.StatusBadRequest, "parent_token is required for delegation")
		return
	}

	childAgentID := req.ChildAgentID
	if childAgentID == "" {
		writeError(w, http.StatusBadRequest, "child_agent_id is required")
		return
	}

	if s.fleetFrozen() {
		if c, err := s.minter.Verify(parentToken); err == nil {
			s.auditRefusal(layerKillSwitch, "DELEGATE", "delegate from "+c.Instance, "Fleet is frozen")
		}
		writeError(w, http.StatusForbidden, "Fleet is frozen")
		return
	}

	parentClaims, err := s.minter.Verify(parentToken)
	if err != nil {
		writeError(w, http.StatusForbidden, "Delegation rejected: invalid parent grant token: "+err.Error())
		return
	}
	if s.delegationRootBlocked(parentClaims) {
		writeError(w, http.StatusForbidden, "Delegation rejected: the delegating agent is not active")
		return
	}
	childAgent, usable := s.delegationChild(parentClaims, childAgentID, req.ChildAppID)
	if !usable {
		writeError(w, http.StatusForbidden, "Delegation rejected: the child agent is not an active agent of the delegating workstation")
		return
	}
	sessionExists, usable := s.delegationSession(parentClaims, req.SessionID)
	if !usable {
		writeError(w, http.StatusForbidden, "Delegation rejected: the session is not a live session of the delegating workstation")
		return
	}

	// A key-bound parent grant can only delegate when the request is signed by that key. Holding the
	// parent token string is not enough: otherwise any process that reads it could mint children.
	delegateURI := s.minter.Issuer() + "/api/v1/grants/delegate"
	var delegateOpts []authz.DelegateOption
	if parentClaims.CnfJKT != "" {
		res, perr := jose.VerifyDPoP(r.Header.Get("DPoP"), http.MethodPost, delegateURI, parentToken, parentClaims.CnfJKT, time.Now(), authz.DPoPWindow)
		if perr != nil {
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
			writeError(w, http.StatusUnauthorized, "Delegation rejected: the parent grant is bound to a key; prove possession with a DPoP header: "+perr.Error())
			return
		}
		if perr := s.minter.MarkDPoPUsed(res.JKT, res.Claims.Jti, res.Claims.Iat); perr != nil {
			writeError(w, http.StatusUnauthorized, "Delegation rejected: "+perr.Error())
			return
		}
	}
	if req.ChildPublicKey != "" || req.ChildProof != "" {
		childJKT := authz.PresenterJKT(req.ChildPublicKey)
		if childJKT == "" || req.ChildProof == "" {
			writeError(w, http.StatusBadRequest, "Delegation rejected: child_public_key must be a base64 Ed25519 key and needs a child_proof signed by it")
			return
		}
		cres, cerr := jose.VerifyDPoP(req.ChildProof, http.MethodPost, delegateURI, parentToken, childJKT, time.Now(), authz.DPoPWindow)
		if cerr != nil {
			writeError(w, http.StatusUnauthorized, "Delegation rejected: the child does not prove possession of its key: "+cerr.Error())
			return
		}
		if cerr := s.minter.MarkDPoPUsed(cres.JKT, cres.Claims.Jti, cres.Claims.Iat); cerr != nil {
			writeError(w, http.StatusUnauthorized, "Delegation rejected: "+cerr.Error())
			return
		}
		delegateOpts = append(delegateOpts, authz.WithChildKey(childJKT))
	}

	// Delegation is between agent instances. The parent grant must belong to one, and the child must be
	// a registered instance started by it that proves its own key (`bapedge identity spawn`).
	if parentClaims.Instance == "" {
		writeError(w, http.StatusForbidden, "Delegation rejected: the parent grant is not bound to an agent instance")
		return
	}
	if req.ChildInstance == "" || req.ChildProof == "" {
		writeError(w, http.StatusBadRequest, "Delegation rejected: child_instance and child_proof are required; register the subagent with `bapedge identity spawn`")
		return
	}
	childInst, found := s.instances.Get(req.ChildInstance)
	if !found || !s.instances.Usable(req.ChildInstance) {
		writeError(w, http.StatusForbidden, "Delegation rejected: the child instance is not registered or is revoked")
		return
	}
	if childInst.Parent != parentClaims.Instance {
		writeError(w, http.StatusForbidden, "Delegation rejected: the child instance was not started by the parent grant's instance")
		return
	}
	if authz.PresenterJKT(req.ChildPublicKey) != childInst.JKT {
		writeError(w, http.StatusForbidden, "Delegation rejected: the child key is not the key registered for that instance")
		return
	}
	// The subagent's own type must be allowed what it is being handed.
	if reason := s.grantRuleRefusal(childInst, firstNonEmpty(req.Action, parentClaims.Action), firstNonEmpty(req.Resource, parentClaims.Resource)); reason != "" {
		s.recordAgentCall(childInst, firstNonEmpty(req.Action, parentClaims.Action), firstNonEmpty(req.Resource, parentClaims.Resource), reason)
		writeError(w, http.StatusForbidden, "Delegation rejected: "+reason)
		return
	}
	delegateOpts = append(delegateOpts, authz.WithChildInstance(childInst.ID, childInst.Parent, childInst.Assurance))
	use := s.accessFor(childInst, firstNonEmpty(req.Action, parentClaims.Action), firstNonEmpty(req.Resource, parentClaims.Resource))
	delegateOpts = append(delegateOpts, authz.WithNotAfter(use.until))

	requestedScopes := req.RequestedScopes
	if len(requestedScopes) == 0 {
		requestedScopes = req.Scopes
	}

	token, expiresAt, childGrantID, childClaims, err := s.minter.DelegateAttenuatedChild(
		parentToken,
		childAgent,
		requestedScopes,
		req.SessionID,
		req.Action,
		req.Resource,
		req.Constraints,
		req.TTLMins,
		delegateOpts...,
	)
	if err != nil {
		if strings.Contains(err.Error(), "PrivilegeEscalationBlocked") {
			s.auditRefusal(layerDelegation, "DELEGATE", "delegate to "+childInst.ID, err.Error())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "PrivilegeEscalationBlocked",
				"message": err.Error(),
				"status":  "forbidden",
			})
			return
		}
		writeError(w, http.StatusForbidden, "Delegation rejected: "+err.Error())
		return
	}
	// Recorded against the subagent, so that revoking it or narrowing its type's rules reaches this grant.
	s.instances.RecordGrant(childInst.ID, childGrantID, expiresAt)
	s.auditAccessGrant(use, childInst.ID, childGrantID)
	s.recordAgentCall(childInst, childClaims.Action, childClaims.Resource, "")

	// An existing session keeps its record; delegation only creates the child's.
	if req.SessionID != "" && !sessionExists && s.sessionStore != nil {
		_, _ = s.sessionStore.Start(session.SessionStartRequest{
			SessionID:       req.SessionID,
			AppID:           childAgent.AppID,
			InstanceID:      childAgent.InstanceID,
			AgentName:       childAgent.AgentName,
			ParentSessionID: childClaims.ParentSessionID,
			ParentAgentID:   childClaims.ParentAgentID,
			ParentGrantID:   childClaims.ParentGrantID,
			RootAgentID:     childClaims.RootAgentID,
			GrantID:         childGrantID,
			Lineage:         childClaims.Lineage,
			LineageTree:     childClaims.LineageTree,
		})
	}

	now := time.Now().UTC()
	s.auditStore.Ingest([]audit.Event{
		{
			Source:      "bap-controlplane",
			SessionID:   req.SessionID,
			Executable:  "bapcontrolplane",
			FullCommand: fmt.Sprintf("DELEGATE_GRANT root=%s parent=%s child=%s lineage=%s", childClaims.RootAgentID, childClaims.ParentAgentID, childClaims.Sub, childClaims.LineageTree),
			Decision:    "allow",
			Reason:      fmt.Sprintf("Attenuated child grant minted for %s within parent boundary (Lineage: %s)", childClaims.Sub, childClaims.LineageTree),
			DurationMs:  1,
			Timestamp:   now.Format(time.RFC3339),
			ExitCode:    0,
			KeyExchange: keyExchange(r),
		},
	})

	tokenType := "Bearer"
	if childClaims.CnfJKT != "" {
		tokenType = "DPoP"
	}
	resp := types.DelegateGrantResponse{
		Token:         token,
		TokenType:     tokenType,
		GrantID:       childGrantID,
		ParentGrantID: childClaims.ParentGrantID,
		RootGrantID:   childClaims.RootGrantID,
		RootAgentID:   childClaims.RootAgentID,
		ParentAgentID: childClaims.ParentAgentID,
		Lineage:       childClaims.Lineage,
		LineageTree:   childClaims.LineageTree,
		ExpiresAt:     expiresAt,
		TTLSecs:       int(time.Until(expiresAt).Seconds()),
		Scopes:        childClaims.Scopes,
		SessionID:     childClaims.SessionID,
		Action:        childClaims.Action,
		Resource:      childClaims.Resource,
		Depth:         childClaims.Depth,
	}
	writeJSON(w, http.StatusOK, resp)
}

// BAP-532: handleRevokeGrant revokes a grant and all its descendants across the fleet
func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		GrantID string `json:"grant_id"`
		Reason  string `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GrantID == "" {
		writeError(w, http.StatusBadRequest, "grant_id is required")
		return
	}
	reason := req.Reason
	if reason == "" {
		reason = "Grant revoked by administrator"
	}

	revokedGrants := s.minter.RevokeGrant(req.GrantID, reason)

	writeJSON(w, http.StatusOK, map[string]any{
		"grant_id":       req.GrantID,
		"revoked_grants": revokedGrants,
		"revoked_count":  len(revokedGrants),
		"status":         "revoked",
		"message":        fmt.Sprintf("Grant %s and %d descendant grants successfully revoked across fleet.", req.GrantID, len(revokedGrants)),
	})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var payload struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.AgentID == "" {
		writeError(w, http.StatusBadRequest, "agent_id is required")
		return
	}

	if err := s.registry.Revoke(payload.AgentID); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	// BAP-532: Cascade revocation to all descendant subagents across the fleet
	if s.sessionStore != nil {
		for _, desc := range s.sessionStore.GetDescendants(payload.AgentID) {
			_ = s.sessionStore.RevokeSession(desc.SessionID, "Root orchestrator "+payload.AgentID+" revoked")
			if desc.GrantID != "" && s.minter != nil {
				s.minter.RevokeGrant(desc.GrantID, "Root orchestrator "+payload.AgentID+" revoked")
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"agent_id": payload.AgentID,
		"status":   string(types.StatusRevoked),
		"message":  "Agent has been revoked. All subsequent grants will be denied.",
	})
}

// handleDeregisterAgent processes agent deregistration (e.g. via 'bap logout' or dashboard).
func (s *Server) handleDeregisterAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	// Serialize logout with device authorization so an in-flight old logout
	// cannot deregister a workstation after a newer login has completed.
	s.deviceSessionsMu.Lock()
	defer s.deviceSessionsMu.Unlock()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var payload struct {
		AgentID      string `json:"agent_id,omitempty"`
		InstanceID   string `json:"instance_id,omitempty"`
		SessionToken string `json:"session_token,omitempty"`
		Target       string `json:"target,omitempty"`
		Reason       string `json:"reason,omitempty"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)

	// Determine target identity to deregister
	target := payload.Target
	if target == "" {
		if payload.AgentID != "" {
			target = payload.AgentID
		} else if payload.InstanceID != "" {
			target = payload.InstanceID
		}
	}

	// If a session token was passed or in Authorization header, verify caller identity
	authHeader := r.Header.Get("Authorization")
	token := payload.SessionToken
	if token == "" && strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimPrefix(authHeader, "Bearer ")
	}

	if !s.isAdminCaller(r) {
		if s.minter == nil {
			writeError(w, http.StatusUnauthorized, "Valid workstation credential required")
			return
		}
		claims, err := s.minter.Verify(token)
		if err != nil || !authz.IsWorkstationCredential(claims) {
			writeError(w, http.StatusUnauthorized, "Valid workstation credential required")
			return
		}
		// The Authorization header was checked on the way in; a token from the body was not.
		if token != authorizationToken(r) {
			if err := s.checkHostProof(r, token); err != nil {
				writeError(w, http.StatusUnauthorized, "This workstation credential is bound to a key; prove possession with an "+hostProofHeader+" header: "+err.Error())
				return
			}
		}
		// A delayed logout from a superseded login must not log out the
		// current session or any other workstation sharing the owner's email.
		for _, requested := range []string{target, payload.AgentID, payload.InstanceID} {
			if requested == "" || requested == claims.InstanceID || requested == claims.AgentID || requested == claims.Sub {
				continue
			}
			a, lookupErr := s.registry.Get(requested)
			if lookupErr != nil || a.InstanceID != claims.InstanceID || a.AppID != claims.AppID || a.SPIFFEID != claims.Sub {
				writeError(w, http.StatusForbidden, "Workstation identity mismatch")
				return
			}
		}
		if target == "" {
			if claims.InstanceID != "" {
				target = claims.InstanceID
			} else if claims.Sub != "" {
				target = claims.Sub
			}
		}
		s.minter.RevokeGrant(claims.GrantID, "Deregistered via logout")
	}

	if target == "" && !s.isAdminCaller(r) {
		writeError(w, http.StatusBadRequest, "agent_id, instance_id, or valid session token is required to deregister")
		return
	}

	agent, err := s.registry.Deregister(target)
	if payload.AgentID != "" && payload.AgentID != target {
		if a2, err2 := s.registry.Deregister(payload.AgentID); err2 == nil && agent == nil {
			agent = a2
			err = nil
		}
	}
	if payload.InstanceID != "" && payload.InstanceID != target {
		if a3, err3 := s.registry.Deregister(payload.InstanceID); err3 == nil && agent == nil {
			agent = a3
			err = nil
		}
	}
	if err != nil {
		if token != "" {
			writeJSON(w, http.StatusOK, map[string]any{
				"deregistered": true,
				"target":       target,
				"message":      "Session revoked and deregistered successfully.",
			})
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	if s.sessionStore != nil {
		if agent != nil {
			_ = s.sessionStore.RevokeSession(agent.AgentID, "Deregistered via logout")
			if agent.InstanceID != "" {
				_ = s.sessionStore.RevokeSession(agent.InstanceID, "Deregistered via logout")
			}
		}
		if payload.AgentID != "" {
			_ = s.sessionStore.RevokeSession(payload.AgentID, "Deregistered via logout")
		}
		if payload.InstanceID != "" {
			_ = s.sessionStore.RevokeSession(payload.InstanceID, "Deregistered via logout")
		}
	}

	s.recordActivity(&types.AgentActivityEvent{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		AgentID:         agent.AgentID,
		Application:     agent.AppID,
		Action:          "bap.logout",
		ActionStatus:    "completed",
		PolicyDecision:  "ALLOW",
		OutcomeCategory: "Success",
		UserID:          agent.OwnerEmail,
		BusinessUnit:    agent.Department,
	})
	s.events.add("deregister", agent.InstanceID, "logged out")

	writeJSON(w, http.StatusOK, map[string]any{
		"deregistered": true,
		"agent_id":     agent.AgentID,
		"app_id":       agent.AppID,
		"instance_id":  agent.InstanceID,
		"status":       string(types.StatusDeregistered),
		"message":      "Agent workstation successfully logged out and deregistered from BAP Control Plane.",
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	agents := s.registry.List()
	s.writeTelemetry(w, r, map[string]any{
		"count":  len(agents),
		"agents": agents,
	})
}

const envoyCheckPath = "/api/v1/auth/envoy"

func (s *Server) handleEnvoyExtAuthz(w http.ResponseWriter, r *http.Request) {
	token := accessToken(r)
	if token == "" {
		w.Header().Set("X-BAP-Decision", "DENY")
		w.Header().Set("WWW-Authenticate", `DPoP algs="EdDSA ES256"`)
		writeError(w, http.StatusUnauthorized, "Blocked by BAP Gateway PEP: missing or malformed BAP grant (Authorization: DPoP <grant>)")
		return
	}
	// Two callers. Envoy's HTTP ext_authz filter (path_prefix "/api/v1/auth/envoy") sends the client's
	// method to prefix + the path it will forward upstream: that is the request to authorize, and any
	// X-Original-* or X-Forwarded-* description of it may have come from the client. A gateway that
	// calls the exact path describes the request itself, in headers it sets.
	var resource, action, host, digest string
	if forwarded, ok := strings.CutPrefix(r.URL.EscapedPath(), envoyCheckPath+"/"); ok {
		resource, action, host = "/"+forwarded, r.Method, r.Host
		if r.URL.RawQuery != "" {
			resource += "?" + r.URL.RawQuery
		}
	} else {
		resource = r.Header.Get("X-Original-Uri")
		if resource == "" {
			resource = r.Header.Get("X-Forwarded-Uri")
		}
		if resource == "" {
			resource = r.URL.Path
		}
		action = r.Header.Get("X-Original-Method")
		if action == "" {
			action = r.Method
		}
		host = r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		digest = r.Header.Get("X-BAP-Request-Digest")
	}
	sessionID := r.Header.Get("X-BAP-Session-ID")
	if action != http.MethodGet && action != http.MethodHead && action != http.MethodOptions && digest == "" {
		writeError(w, http.StatusForbidden, "Writes require a trusted gateway request digest bound to the presenter proof")
		return
	}

	// Envoy ext_authz sends no request digest, so degraded writes are refused when enforced (ADR-011 Step 5).
	if !s.checkDegradedWriteApproval(w, token, action, resource, "") {
		return
	}

	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http"
	}
	claims, err := s.consumePresentedGrant(token, authz.PresentedRequest{DPoP: r.Header.Get("DPoP"), Method: action, URI: scheme + "://" + host + resource}, action, resource, sessionID, digest, keyExchange(r))
	if err != nil {
		w.Header().Set("X-BAP-Decision", "DENY")
		writeError(w, http.StatusForbidden, "BAP Grant authorization failed: "+err.Error())
		return
	}

	w.Header().Set("X-BAP-Decision", "ALLOW")
	w.Header().Set("X-BAP-Verified-Workload", claims.Workload())
	// Always set, so a client cannot supply its own.
	w.Header().Set("X-BAP-Verified-Host", claims.Sub)
	w.Header().Set("X-BAP-Verified-App", claims.AppID)
	w.Header().Set("X-BAP-Containment", string(claims.Containment.Effective()))
	if claims.LineageTree != "" {
		w.Header().Set("X-BAP-Verified-Lineage", claims.LineageTree)
	}
	if claims.RootAgentID != "" {
		w.Header().Set("X-BAP-Verified-Root-Agent", claims.RootAgentID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "authorized",
		"containment":     claims.Containment,
		"workload":        claims.Workload(),
		"host":            claims.Sub,
		"app_id":          claims.AppID,
		"grant_id":        claims.GrantID,
		"session_id":      claims.SessionID,
		"action":          claims.Action,
		"resource":        claims.Resource,
		"policy_version":  claims.PolicyVersion,
		"scopes":          claims.Scopes,
		"lineage":         claims.Lineage,
		"lineage_tree":    claims.LineageTree,
		"root_agent_id":   claims.RootAgentID,
		"parent_grant_id": claims.ParentGrantID,
	})
}

func (s *Server) handleFinancialRecords(w http.ResponseWriter, r *http.Request) {
	workload := r.Header.Get("X-BAP-Verified-Workload")
	appID := r.Header.Get("X-BAP-Verified-App")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "success",
		"gateway":           "envoy-podman-pep",
		"pep_decision":      "ALLOW",
		"verified_workload": workload,
		"verified_app":      appID,
		"security_boundary": "Perimeter Gateway Enforcement Verified (Envoy Proxy)",
		"accounts": []map[string]any{
			{"account_id": "ACC-98124", "holder": "Apex Capital Management", "balance": 42500000.00, "currency": "USD", "risk_tier": "Tier-1"},
			{"account_id": "ACC-54219", "holder": "Global Sovereign Fund LTD", "balance": 18200000.00, "currency": "EUR", "risk_tier": "Tier-1"},
			{"account_id": "ACC-11048", "holder": "Enterprise Treasury Reserve", "balance": 95000000.00, "currency": "USD", "risk_tier": "Critical"},
		},
	})
}

func (s *Server) handleGetPolicyBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	bundle := s.policyStore.GetBundle()
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handlePolicySync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req policy.SyncRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	agentVer := req.AgentVersion
	if agentVer == "" {
		agentVer = r.Header.Get("X-BAP-Agent-Version")
	}
	if s.policyStore.PolicyLeaseRequired() && !req.SupportsPolicyLease {
		writeError(w, http.StatusUpgradeRequired, "Upgrade this edge client before enabling signed offline policy leases")
		return
	}

	// Min-version evaluation
	if s.minEdgeVersion != "" {
		if agentVer == "" || version.Compare(agentVer, s.minEdgeVersion) < 0 {
			w.Header().Set("X-BAP-Min-Edge-Version", s.minEdgeVersion)
			writeJSON(w, http.StatusOK, policy.SyncResponse{
				Directive:      policy.DirectiveUpdateRequired,
				Bundle:         nil,
				ServerVersion:  version.Version,
				MinEdgeVersion: s.minEdgeVersion,
				Message:        fmt.Sprintf("UPGRADE_REQUIRED: Client version %s is deprecated. Minimum required version is %s.", agentVer, s.minEdgeVersion),
			})
			// Not yet authenticated, so no machine is named.
			s.events.add("refused", "", "policy sync: client too old")
			return
		}
	}

	// Identity comes from the enrollment credential, never from the request body. A presented
	// but invalid credential (revoked, logged out, blocked, forged) gets nothing.
	machine := ""
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		claims, idErr := s.workstationIdentity(r)
		if idErr != nil {
			s.events.add("refused", "", "policy sync: enrollment credential not accepted: "+idErr.Error())
			writeError(w, http.StatusUnauthorized, "Valid enrolled workstation credential required")
			return
		}
		machine = claims.InstanceID
		asset, ok := s.policyStore.EnrolledAsset(claims.InstanceID)
		if !ok { // enrolled before asset binding existed: bind on first authenticated sync
			reported := req.AssetID
			if !validAssetID(reported) {
				reported = ""
			}
			asset = s.policyStore.BindEnrolledAsset(claims.InstanceID, reported)
		}
		req.AssetID = asset
	} else {
		if s.IsProductionMode() || os.Getenv("BAP_POLICY_SYNC_REQUIRE_AUTH") == "1" {
			writeError(w, http.StatusUnauthorized, "Enrollment credential required for policy sync")
			return
		}
		// Unenrolled/legacy caller: fleet default only, never a machine's overrides.
		req.AssetID = ""
	}

	resp := s.policyStore.Sync(req)
	resp.ServerVersion = version.Version
	resp.MinEdgeVersion = s.minEdgeVersion
	if machine != "" {
		detail := fmt.Sprintf("%s · client %s", resp.Directive, agentVer)
		for _, g := range resp.DangerGrants {
			detail += " · danger: " + g.ID
		}
		s.events.add("policy_sync", machine, detail)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePolicyPubKey publishes the public half of the policy-signing key. Clients pin it
// at enrollment (trust on first use over the already-trusted control plane TLS channel) and
// from then on accept only bundles signed by that key.
func (s *Server) handlePolicyPubKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	signer := s.policyStore.Signer()
	if signer == nil {
		writeError(w, http.StatusServiceUnavailable, "Policy signing is not configured on this control plane")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"alg":        policy.SigAlgEd25519,
		"key_id":     signer.KeyID(),
		"public_key": signer.PublicKeyB64(),
	})
}

// SetPolicyKeyDir tells the API where the signing key lives so it can be rotated.
func (s *Server) SetPolicyKeyDir(dir string) { s.policyKeyDir = dir }

// handlePolicyRotateKey generates a new policy-signing key and a rotation link signed by the
// current one. Enrolled workstations follow the link automatically on their next sync; nothing
// needs to be done on any machine.
func (s *Server) handlePolicyRotateKey(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminCaller(r) {
		writeError(w, http.StatusUnauthorized, "Administrator authentication required")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if os.Getenv("BAP_POLICY_SIGNING_SEED") != "" {
		writeError(w, http.StatusConflict, "The key is supplied by BAP_POLICY_SIGNING_SEED; rotate by moving it to BAP_POLICY_SIGNING_SEED_PREVIOUS and setting a new seed")
		return
	}
	cur := s.policyStore.Signer()
	if cur == nil || s.policyKeyDir == "" {
		writeError(w, http.StatusServiceUnavailable, "Policy signing is not configured for rotation")
		return
	}
	next, err := cur.RotateAndPersist(s.policyKeyDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Rotation failed: "+err.Error())
		return
	}
	s.policyStore.RotateSigner(next)
	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-admin", Executable: "POLICY_KEY_ROTATION", FullCommand: "policy-key rotate",
			Decision: "UPDATED", Reason: fmt.Sprintf("Policy signing key rotated %s -> %s", cur.KeyID(), next.KeyID()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		}})
	}
	writeJSON(w, http.StatusOK, map[string]string{"old_key_id": cur.KeyID(), "new_key_id": next.KeyID()})
}

func validAssetID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// handlePolicySettings is the admin API for control-plane-owned enforcement settings.
//
//	GET    /api/v1/admin/policy/settings                       -> fleet default + per-asset overrides
//	POST   /api/v1/admin/policy/settings {asset_id, zsp_read_exempt}
//	                                       asset_id "*" (or omitted) sets the fleet default
//	DELETE /api/v1/admin/policy/settings?asset_id=<id>         -> machine follows the fleet again
//	POST   /api/v1/admin/policy/settings {write_approval: {approver, sign_in_max_age_seconds}}
//	                                       organization-wide, sent on its own
//
// Changes to client settings bump the single policy version, are Ed25519-signed per asset on the
// next sync, and are picked up within the sync interval (seconds). Write approval is enforced by the
// control plane and is not sent to clients. Every change is audited.
func (s *Server) handlePolicySettings(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminCaller(r) {
		writeError(w, http.StatusUnauthorized, "Administrator authentication required")
		return
	}
	record := func(cmd, reason string) {
		s.events.add("admin", "", reason)
		if s.auditStore == nil {
			return
		}
		_, _ = s.auditStore.Ingest([]audit.Event{{
			Source: "controlplane-admin", Executable: "POLICY_SETTINGS", FullCommand: cmd,
			Decision: "UPDATED", Reason: reason, Timestamp: time.Now().UTC().Format(time.RFC3339),
		}})
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.policyStore.Settings())
	case http.MethodPost:
		var req struct {
			AssetID        string  `json:"asset_id"`
			ZSPReadExempt  *bool   `json:"zsp_read_exempt"`
			PromptCapture  *string `json:"prompt_capture"`
			PermissionTier *struct {
				ID   string `json:"id"`
				Tier string `json:"tier"`
			} `json:"permission_tier"`
			PermissionPreset *string            `json:"permission_preset"`
			PermissionReset  *bool              `json:"permission_reset"`
			GrantRules       *policy.GrantRules `json:"grant_rules"`
			WriteApproval    *struct {
				Approver            *string `json:"approver"`
				SignInMaxAgeSeconds *int    `json:"sign_in_max_age_seconds"`
				Enforce             *bool   `json:"enforce"`
			} `json:"write_approval"`
			Danger *struct {
				Asset   string  `json:"asset_id"`
				Option  string  `json:"option"`
				Enabled bool    `json:"enabled"`
				Hours   float64 `json:"hours"`
				Reason  string  `json:"reason"`
				Confirm string  `json:"confirm"`
			} `json:"danger"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		if req.Danger != nil {
			// The danger zone. Sent on its own, so that a refused request changes nothing. Switching an
			// option ON needs the machine's id typed back and a reason; switching it OFF needs neither.
			if req.GrantRules != nil || req.PromptCapture != nil || req.ZSPReadExempt != nil || req.WriteApproval != nil ||
				req.PermissionTier != nil || req.PermissionPreset != nil || req.PermissionReset != nil || strings.TrimSpace(req.AssetID) != "" {
				writeError(w, http.StatusBadRequest, "danger must be sent on its own")
				return
			}
			d := req.Danger
			asset := strings.TrimSpace(d.Asset)
			if d.Enabled && strings.TrimSpace(d.Confirm) != asset {
				writeError(w, http.StatusBadRequest, "To switch a danger-zone option on, type the machine's id in confirm")
				return
			}
			if d.Enabled && d.Hours <= 0 {
				writeError(w, http.StatusBadRequest, "hours is required to switch a danger-zone option on")
				return
			}
			entry, err := s.policyStore.SetDanger(asset, d.Option, d.Enabled, time.Duration(d.Hours*float64(time.Hour)), "admin", d.Reason)
			if errors.Is(err, policy.ErrDangerSetting) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
				return
			}
			if d.Enabled {
				record(fmt.Sprintf("policy-settings --danger %s on machine %s", d.Option, asset),
					fmt.Sprintf("DANGER ZONE: %s switched ON for machine %s until %s. Reason: %s", d.Option, asset, entry.Until, entry.Reason))
			} else {
				record(fmt.Sprintf("policy-settings --danger %s off machine %s", d.Option, asset),
					fmt.Sprintf("Danger zone: %s switched OFF for machine %s", d.Option, asset))
			}
			writeJSON(w, http.StatusOK, s.policyStore.Settings())
			return
		}
		if req.GrantRules != nil {
			// Sent on its own, so that a refused request changes nothing.
			if strings.TrimSpace(req.AssetID) != "" || req.PromptCapture != nil || req.ZSPReadExempt != nil || req.WriteApproval != nil ||
				req.PermissionTier != nil || req.PermissionPreset != nil || req.PermissionReset != nil {
				writeError(w, http.StatusBadRequest, "grant_rules is organization-wide and must be sent on its own")
				return
			}
			before, err := s.policyStore.SetGrantRules(*req.GrantRules)
			if errors.Is(err, policy.ErrGrantRule) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
				return
			}
			after := s.policyStore.GrantRules()
			revoked := s.revokeNarrowedGrants(before.Narrowed(after))
			rules, _ := json.Marshal(after)
			record("policy-settings --grant_rules "+string(rules),
				fmt.Sprintf("Grant rules changed: enforce %t -> %t, %d -> %d rules, %d grants revoked", before.Enforce, after.Enforce, len(before.Rules), len(after.Rules), len(revoked)))
			writeJSON(w, http.StatusOK, s.policyStore.Settings())
			return
		}
		if req.WriteApproval != nil {
			// Sent on its own, so that a refused request changes nothing.
			if asset := strings.TrimSpace(req.AssetID); (asset != "" && asset != policy.FleetAssetID) || req.PromptCapture != nil || req.ZSPReadExempt != nil {
				writeError(w, http.StatusBadRequest, "write_approval is organization-wide and must be sent on its own")
				return
			}
			var enforceArg []bool
			if req.WriteApproval.Enforce != nil {
				enforceArg = []bool{*req.WriteApproval.Enforce}
			}
			before, after, err := s.policyStore.SetWriteApproval(req.WriteApproval.Approver, req.WriteApproval.SignInMaxAgeSeconds, enforceArg...)
			if errors.Is(err, policy.ErrWriteApprovalSetting) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
				return
			}
			record(fmt.Sprintf("policy-settings --write_approval approver=%s sign_in_max_age_seconds=%d", after.Approver, after.SignInMaxAgeSeconds),
				fmt.Sprintf("Write approval changed from approver=%s sign_in_max_age_seconds=%d", before.Approver, before.SignInMaxAgeSeconds))
			writeJSON(w, http.StatusOK, s.policyStore.Settings())
			return
		}
		if req.PermissionTier != nil || req.PermissionPreset != nil || (req.PermissionReset != nil && *req.PermissionReset) {
			// Organization-wide permission toggles, sent on their own so a refused request changes nothing.
			if asset := strings.TrimSpace(req.AssetID); (asset != "" && asset != policy.FleetAssetID) || req.PromptCapture != nil || req.ZSPReadExempt != nil {
				writeError(w, http.StatusBadRequest, "permission toggles are fleet-wide and must be sent on their own")
				return
			}
			var perr error
			var what string
			switch {
			case req.PermissionTier != nil:
				perr = s.policyStore.SetPermissionTier(req.PermissionTier.ID, req.PermissionTier.Tier)
				what = fmt.Sprintf("toggle %s=%s", req.PermissionTier.ID, strings.ToLower(req.PermissionTier.Tier))
			case req.PermissionPreset != nil:
				perr = s.policyStore.SetPermissionPreset(*req.PermissionPreset)
				what = "preset " + strings.ToLower(*req.PermissionPreset)
			default:
				perr = s.policyStore.ResetPermissionTiers()
				what = "reset to defaults"
			}
			if errors.Is(perr, policy.ErrPermissionSetting) {
				writeError(w, http.StatusBadRequest, perr.Error())
				return
			}
			if perr != nil {
				writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+perr.Error())
				return
			}
			record("policy-settings --permission "+what, "Permission toggles changed: "+what)
			writeJSON(w, http.StatusOK, s.policyStore.Settings())
			return
		}
		if req.PromptCapture != nil {
			// Fleet-wide, administrator-owned: prompt reporting is on unless an admin says otherwise.
			if !policy.ValidPromptCapture(*req.PromptCapture) {
				writeError(w, http.StatusBadRequest, "prompt_capture must be one of: required, user_controlled, off")
				return
			}
			if _, err := s.policyStore.SetPromptCapture(*req.PromptCapture); err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
				return
			}
			record(fmt.Sprintf("policy-settings --prompt_capture=%s", policy.NormalizePromptCapture(*req.PromptCapture)),
				fmt.Sprintf("Prompt capture mode set to %s", s.policyStore.PromptCaptureMode()))
			if req.ZSPReadExempt == nil {
				writeJSON(w, http.StatusOK, s.policyStore.Settings())
				return
			}
		}
		if req.ZSPReadExempt == nil {
			writeError(w, http.StatusBadRequest, "zsp_read_exempt or prompt_capture is required")
			return
		}
		asset := strings.TrimSpace(req.AssetID)
		if asset == "" {
			asset = policy.FleetAssetID
		}
		if asset != policy.FleetAssetID && !validAssetID(asset) {
			writeError(w, http.StatusBadRequest, "asset_id must be '*' or 1-128 chars of [A-Za-z0-9._:-]")
			return
		}
		if asset != policy.FleetAssetID && !s.policyStore.AssetKnown(asset) {
			writeError(w, http.StatusNotFound, "asset_id is not an enrolled machine on this control plane. "+
				"GET this endpoint and use an id from enrolled_assets; a machine appears there once it has enrolled and synced "+
				"(after a control plane redeploy that is within seconds of its next sync).")
			return
		}
		if _, err := s.policyStore.SetReadExempt(asset, *req.ZSPReadExempt, "admin"); err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
			return
		}
		record(fmt.Sprintf("policy-settings --asset=%s --zsp_read_exempt=%v", asset, *req.ZSPReadExempt),
			fmt.Sprintf("ZSP read exemption set to %v for %s", *req.ZSPReadExempt, asset))
		writeJSON(w, http.StatusOK, s.policyStore.Settings())
	case http.MethodDelete:
		asset := strings.TrimSpace(r.URL.Query().Get("asset_id"))
		if asset == "" || asset == policy.FleetAssetID || !validAssetID(asset) {
			writeError(w, http.StatusBadRequest, "asset_id of a specific machine is required")
			return
		}
		removed, err := s.policyStore.ClearAssetOverride(asset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to persist policy settings: "+err.Error())
			return
		}
		if !removed {
			writeError(w, http.StatusNotFound, "no override for that asset")
			return
		}
		record(fmt.Sprintf("policy-settings --asset=%s --clear", asset), "Per-asset override removed; asset follows fleet default")
		writeJSON(w, http.StatusOK, s.policyStore.Settings())
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleEnforcementTier(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		bundle := s.policyStore.GetBundle()
		tier := bundle.EnforcementTier
		if tier == "" {
			if bundle.StrictToolEnforcement {
				tier = "tier_2_strict"
			} else {
				tier = "tier_1_standard"
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tier":                    tier,
			"enforcement_tier":        tier,
			"strict_tool_enforcement": bundle.StrictToolEnforcement,
			"default_tier":            "tier_1_standard",
			"description":             "Tier 1 Standard is the default across all workstations (Prompt Observability + Inviolable Credential Boundaries). Tier 2 Strict Tool Enforcement is only active when commanded by Control Plane.",
		})
		return
	}

	if r.Method == http.MethodPost {
		if !s.isAdminCaller(r) {
			writeError(w, http.StatusUnauthorized, "Administrator authentication required to set enforcement tier")
			return
		}
		var req struct {
			Tier   string `json:"tier"`
			Strict *bool  `json:"strict_tool_enforcement"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		strict := false
		if req.Strict != nil {
			strict = *req.Strict
		} else if strings.EqualFold(req.Tier, "2") || strings.EqualFold(req.Tier, "tier_2") || strings.EqualFold(req.Tier, "strict") || strings.EqualFold(req.Tier, "tier_2_strict") {
			strict = true
		}
		s.policyStore.SetStrictToolEnforcement(strict)
		bundle := s.policyStore.GetBundle()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":                  "updated",
			"tier":                    bundle.EnforcementTier,
			"enforcement_tier":        bundle.EnforcementTier,
			"strict_tool_enforcement": bundle.StrictToolEnforcement,
		})
		return
	}
	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

func (s *Server) handleAuditIngest(w http.ResponseWriter, r *http.Request) {
	receivedAt := time.Now().UTC()
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	serviceCaller := !s.isAdminCaller(r) && s.isTelemetryCaller(r)
	var enrolled *authz.GrantClaims
	if !s.isAdminCaller(r) && !serviceCaller {
		var err error
		enrolled, err = s.workstationIdentity(r)
		if err != nil {
			writeError(w, 401, "Valid enrolled workstation credential required")
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10MB limit for batch audit logs
	var payload json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	var events []audit.Event
	if err := json.Unmarshal(payload, &events); err != nil {
		var single audit.Event
		if errSingle := json.Unmarshal(payload, &single); errSingle != nil {
			writeError(w, http.StatusBadRequest, "Payload must be an audit event or array of events")
			return
		}
		events = []audit.Event{single}
	}
	if !s.isAdminCaller(r) && !serviceCaller {
		for i := range events {
			events[i].InstanceID, events[i].UserID, events[i].UserEmail, events[i].SPIFFEID = enrolled.InstanceID, enrolled.Sub, enrolled.UserEmail, enrolled.SPIFFEID
		}
		if err := s.sessionStore.ReserveReportingSessions(events, func(id string) string { return s.recoveredSessionSVID(enrolled.InstanceID, enrolled.SPIFFEID, id) }); err != nil {
			writeError(w, 403, err.Error())
			return
		}
	}
	if serviceCaller {
		for i := range events {
			events[i].Source = "bap-gateway-pep"
			events[i].ReportingLayer = "gateway"
			events[i].InstanceID, events[i].UserID, events[i].UserEmail, events[i].SPIFFEID = "", "", "", ""
		}
	}
	// A workstation may report its local checks, never a control-plane verdict.
	for i := range events {
		events[i].DefenseObservations = filterLocalDefense(events[i])
		boundWorkstationEvidence(&events[i])
		// Only the component that terminated TLS may name the key exchange. The gateway reports
		// what it saw from its own client; any other reporter's value is replaced.
		if serviceCaller {
			events[i].KeyExchange = bounded(events[i].KeyExchange)
		} else {
			events[i].KeyExchange = keyExchange(r)
		}
	}

	accepted, err := s.auditStore.IngestAccepted(events)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to ingest audit events: "+err.Error())
		return
	}
	if enrolled != nil && len(accepted) > 0 {
		// Events are arriving from this workstation: the sync check must not call it silent.
		s.auditSync.NoteEvent(enrolled.InstanceID, receivedAt)
	}

	// Link events to sessions
	if s.sessionStore != nil {
		for _, ev := range accepted {
			if ev.SessionID != "" {
				// A collector's session correlation is not workstation proof and
				// must never refresh presence or mutate an owner's session counters.
				if serviceCaller {
					continue
				}
				s.sessionStore.RecordEvent(ev.SessionID, ev)
				if enrolled != nil && s.registry != nil {
					// Reconstruct the master using verified enrollment identity first;
					// the producer's app label is only a subagent observation.
					s.registry.EnsureSessionAgent(enrolled.AppID, enrolled.InstanceID, enrolled.SPIFFEID, enrolled.UserEmail, "", enrolled.AgentName)
					s.registry.EnsureSessionAgent(ev.Source, enrolled.InstanceID, enrolled.SPIFFEID, enrolled.UserEmail, "")
				}
				if sess, err := s.sessionStore.Get(ev.SessionID); err == nil && sess != nil {
					actEv := s.sessionToActivityEvent(sess)
					s.IngestActivity(actEv)
				}
			}
		}
	}

	valid, _ := s.auditStore.VerifyAppend()
	var maxEventAgeMs int64
	for _, ev := range accepted {
		if produced, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
			if age := receivedAt.Sub(produced).Milliseconds(); age > maxEventAgeMs {
				maxEventAgeMs = age
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ingested":         len(accepted),
		"durable":          s.durable != nil,
		"server_epoch":     s.serverEpoch,
		"received_at":      receivedAt.Format(time.RFC3339Nano),
		"processing_ms":    time.Since(receivedAt).Milliseconds(),
		"max_event_age_ms": maxEventAgeMs,
		"chain_valid":      valid,
		"receipt_hash":     s.auditStore.LastHash(),
		"status":           "acknowledged",
	})
}

func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 10000 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 10000")
			return
		}
		limit = parsed
	}
	events := s.auditStore.List(limit)
	valid, chainErr := s.auditStore.VerifyChain()
	chainStatus := "valid"
	if !valid || chainErr != nil {
		chainStatus = "corrupted"
	}

	s.writeTelemetry(w, r, map[string]any{
		"count":        len(events),
		"chain_status": chainStatus,
		"events":       events,
	})
}

func (s *Server) handleRevokeApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		AppID string `json:"app_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	if req.AppID == "" {
		writeError(w, http.StatusBadRequest, "app_id is required")
		return
	}

	revokedCount, err := s.registry.RevokeApp(req.AppID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to revoke app: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"app_id":        req.AppID,
		"revoked_count": revokedCount,
		"status":        "revoked",
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		AgentID   string `json:"agent_id"`
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	id := req.SessionID
	if id == "" {
		id = req.AgentID
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "agent_id or session_id is required")
		return
	}

	var sessionFound, agentFound bool
	// The event names the machine when the session is known, otherwise the id that was sent.
	machine, detail := id, "session "+id
	// Every answer below that stops the session is a 200, so read the decision from the reply itself.
	stopped, send := "", writeJSON
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		if m, ok := v.(map[string]any); ok && m["status"] != "alive" {
			stopped, _ = m["status"].(string)
		}
		send(w, code, v)
	}
	defer func() {
		kind := "heartbeat"
		if stopped != "" {
			kind, detail = "refused", "heartbeat: "+stopped+" · "+detail
		} else if !sessionFound && !agentFound {
			kind, detail = "refused", "heartbeat: unknown id · "+detail
		}
		s.events.add(kind, machine, detail)
	}()

	if s.sessionStore != nil {
		if s.sessionStore.IsRevoked(id) || s.sessionStore.IsUserRevoked(id) {
			writeJSON(w, http.StatusOK, map[string]any{
				"id":         id,
				"session_id": id,
				"status":     "revoked",
				"action":     "terminate",
				"reason":     "Session authority revoked by administrator",
				"time":       time.Now().UTC(),
			})
			return
		}
		if sess, err := s.sessionStore.GetSummary(id); err == nil {
			if sess.InstanceID != "" {
				machine = sess.InstanceID
			}
			parentRevoked := false
			if sess.ParentSessionID != "" && s.sessionStore.IsRevoked(sess.ParentSessionID) {
				parentRevoked = true
			}
			if sess.RootAgentID != "" && (s.sessionStore.IsRevoked(sess.RootAgentID) || (s.registry != nil && s.registry.IsRevoked(sess.RootAgentID))) {
				parentRevoked = true
			}
			if sess.GrantID != "" && s.minter != nil {
				if isRev, _ := s.minter.IsGrantRevoked(sess.GrantID); isRev {
					parentRevoked = true
				}
			}
			if sess.ParentGrantID != "" && s.minter != nil {
				if isRev, _ := s.minter.IsGrantRevoked(sess.ParentGrantID); isRev {
					parentRevoked = true
				}
			}
			if sess.Status == "revoked" || parentRevoked || s.sessionStore.IsUserRevoked(sess.UserID) || s.sessionStore.IsUserRevoked(sess.UserEmail) {
				_ = s.sessionStore.RevokeSession(id, "Parent authority or session revoked by administrator")
				writeJSON(w, http.StatusOK, map[string]any{
					"id":         id,
					"session_id": id,
					"status":     "revoked",
					"action":     "terminate",
					"reason":     "Session authority revoked by administrator",
					"time":       time.Now().UTC(),
				})
				return
			}
			// A session reaped by the idle timer that is still heartbeating is alive, not finished: let it
			// fall through to Heartbeat(), which resurrects it. Any other close reason is final.
			if sess.Status == "closed" && sess.CloseReason != "idle_timeout" {
				// "kill" is for a session an administrator stopped. One that ended by itself only closes.
				action := "terminate"
				if session.WasStopped(sess.CloseReason) {
					action = "kill"
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"id":         id,
					"session_id": id,
					"status":     "closed",
					"action":     action,
					"reason":     "Session closed",
					"time":       time.Now().UTC(),
				})
				return
			}
		}
		if sess, err := s.sessionStore.Heartbeat(id); err == nil {
			sessionFound = true
			if sess.Status == "revoked" {
				writeJSON(w, http.StatusOK, map[string]any{
					"id":         id,
					"session_id": id,
					"status":     "revoked",
					"action":     "terminate",
					"reason":     "Session authority revoked by administrator",
					"time":       time.Now().UTC(),
				})
				return
			}
			if sess.Status == "quarantined" {
				writeJSON(w, http.StatusOK, map[string]any{
					"id":         id,
					"session_id": id,
					"status":     "quarantined",
					"action":     "quarantine",
					"reason":     "Session quarantined by administrator or missing heartbeats",
					"time":       time.Now().UTC(),
				})
				return
			}
			if s.registry != nil {
				instanceID := sess.InstanceID
				if instanceID == "" {
					instanceID = sess.SessionID
				}
				if err := s.registry.HeartbeatInstance(sess.AppID, instanceID); err == nil {
					agentFound = true
				} else if agent := s.registry.EnsureSessionAgent(sess.AppID, instanceID, sess.SPIFFEID, sess.UserEmail, sess.Hostname); agent != nil && agent.Status != types.StatusRevoked {
					// The session store is durable while the registry is in-memory.
					// Recreate presence after a control-plane restart on the first heartbeat.
					agentFound = true
				}
			}
		}
	}

	if s.registry != nil {
		if agent, err := s.registry.Get(id); err == nil && agent.Status == types.StatusRevoked {
			writeJSON(w, http.StatusOK, map[string]any{
				"id":       id,
				"agent_id": id,
				"status":   "revoked",
				"action":   "terminate",
				"reason":   "Agent authority revoked by administrator",
				"time":     time.Now().UTC(),
			})
			return
		}
		if agent, err := s.registry.Get(id); err == nil && agent.Status == types.StatusQuarantined {
			writeJSON(w, http.StatusOK, map[string]any{
				"id":       id,
				"agent_id": id,
				"status":   "quarantined",
				"action":   "quarantine",
				"reason":   "Agent endpoint quarantined: missing heartbeats or hook tampering detected",
				"time":     time.Now().UTC(),
			})
			return
		}
		if err := s.registry.Heartbeat(id); err == nil {
			agentFound = true
		}
	}

	if !sessionFound && !agentFound {
		writeError(w, http.StatusNotFound, fmt.Sprintf("Neither active agent nor session found for ID %q", id))
		return
	}

	enrollmentRequired := false
	if s.registry != nil {
		if agent, err := s.registry.Get(id); err == nil {
			enrollmentRequired = agent.RecoveryOnly
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enrollment_required": enrollmentRequired,
		"id":                  id,
		"agent_id":            id,
		"status":              "alive",
		"scan_epoch":          s.discoveryEpoch(r, id),
		"time":                time.Now().UTC(),
		"session":             sessionFound,
		"agent":               agentFound,
	})
}

func (s *Server) handleInspectorData(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var isUserRevoked func(string) bool
	if s.sessionStore != nil {
		isUserRevoked = s.sessionStore.IsUserRevoked
	}
	agents := s.registry.ListVisible(2*time.Hour, isUserRevoked)
	centralEvents := s.auditStore.List(200)
	valid, chainErr := s.auditStore.VerifyChain()
	chainStatus := "valid"
	if !valid || chainErr != nil {
		chainStatus = "corrupted"
	}

	bundle := s.policyStore.GetBundle()

	// Read local ltd-audit.jsonl lines if present
	var edgeLogs []map[string]any
	candidates := []string{
		".bapstate/audit.jsonl",
		"../.bapstate/audit.jsonl",
		"../../.bapstate/audit.jsonl",
		"ltd-audit.jsonl",
		"../ltd-audit.jsonl",
		"../../ltd-audit.jsonl",
		"bap-edge/ltd-audit.jsonl",
		"../bap-edge/ltd-audit.jsonl",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append([]string{filepath.Join(home, ".bapstate", "audit.jsonl")}, candidates...)
	}
	for _, c := range candidates {
		if data, err := os.ReadFile(c); err == nil && len(data) > 0 {
			lines := strings.Split(string(data), "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var item map[string]any
				if err := json.Unmarshal([]byte(line), &item); err == nil {
					edgeLogs = append(edgeLogs, item)
				}
			}
			if len(edgeLogs) > 0 {
				break
			}
		}
	}

	liveAgentInstances := make(map[string]bool)
	for _, a := range agents {
		if a.Status == types.StatusActive {
			if a.InstanceID != "" {
				liveAgentInstances[a.InstanceID] = true
			}
			if a.AgentID != "" {
				liveAgentInstances[a.AgentID] = true
			}
		}
	}

	var sessionsList any = []any{}
	var revokedSessions []string
	var revokedUsers []string
	if s.sessionStore != nil {
		rawSessions := s.sessionStore.ListVisible(5000, 2*time.Hour)
		for _, sess := range rawSessions {
			// Coupling: if host agent is offline, sessions attached to it cannot be active
			if sess.Status == "active" && len(agents) > 0 {
				inst := sess.InstanceID
				if inst == "" {
					inst = sess.SessionID
				}
				if !liveAgentInstances[inst] && !liveAgentInstances[sess.SessionID] {
					sess.Status = "offline"
				}
			}
		}
		sessionsList = rawSessions
		revokedSessions = s.sessionStore.ListRevoked()
		revokedUsers = s.sessionStore.ListRevokedUsers()
	}

	s.lastDemoMu.RLock()
	lastAct := s.lastDemoAction
	s.lastDemoMu.RUnlock()

	isAdmin := s.isAdminCaller(r) || (s.adminToken == "" && isLoopbackAddress(r.RemoteAddr))
	if !isAdmin {
		maskedCentral := make([]audit.Event, len(centralEvents))
		for i, ev := range centralEvents {
			maskedEv := ev
			if maskedEv.UserPrompt != "" {
				maskedEv.UserPrompt = "[Protected: Leadership Authentication Required]"
			}
			maskedCentral[i] = maskedEv
		}
		centralEvents = maskedCentral
	}

	var intentCounts map[string]int
	var totalPrompts int
	var intentWindows session.IntentWindows
	if s.sessionStore != nil {
		intentCounts, totalPrompts = s.sessionStore.GetIntentStats()
		intentWindows = s.sessionStore.GetIntentWindows()
	} else {
		intentCounts = make(map[string]int)
	}

	resp := map[string]any{
		"service":                "bapcontrolplane",
		"trust_domain":           s.registry.TrustDomain(),
		"chain_status":           chainStatus,
		"agents":                 agents,
		"sessions":               sessionsList,
		"revoked_sessions":       revokedSessions,
		"revoked_users":          revokedUsers,
		"central_events":         centralEvents,
		"edge_events":            edgeLogs,
		"last_demo_action":       lastAct,
		"intent_counts":          intentCounts,
		"total_prompts":          totalPrompts,
		"intent_windows":         intentWindows,
		"policy_version":         bundle.Version,
		"policy_digest":          bundle.Digest,
		"policy_cedar":           bundle.PolicyCedar,
		"policy_schema":          bundle.SchemaJSON,
		"kill_switch":            bundle.KillSwitch,
		"demo_mode":              s.demoMode,
		"admin_authorized":       isAdmin,
		"user_prompt_visibility": map[string]any{"admin_only": true, "unlocked": isAdmin},
		"server_time":            time.Now().UTC(),
	}
	s.writeTelemetry(w, r, resp)
}

func (s *Server) handleGetRevocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	bundle := s.policyStore.GetBundle()
	var revokedSessions []string
	var revokedUsers []string
	if s.sessionStore != nil {
		revokedSessions = s.sessionStore.ListRevoked()
		revokedUsers = s.sessionStore.ListRevokedUsers()
	}

	var deregisteredAgents []string
	var quarantinedAgents []string
	var revokedAgents []string
	if s.registry != nil {
		allAgents := s.registry.ListAll()
		activeInstances := make(map[string]bool)
		for _, a := range allAgents {
			if a.Status == types.StatusActive && a.InstanceID != "" {
				activeInstances[strings.ToLower(a.InstanceID)] = true
			}
		}

		for _, a := range allAgents {
			if a.Status == types.StatusDeregistered {
				if a.AgentID != "" {
					deregisteredAgents = append(deregisteredAgents, a.AgentID)
				}
				if a.InstanceID != "" && a.SupersededBy == "" && !activeInstances[strings.ToLower(a.InstanceID)] {
					deregisteredAgents = append(deregisteredAgents, a.InstanceID)
				}
			} else if a.Status == types.StatusQuarantined {
				if a.AgentID != "" {
					quarantinedAgents = append(quarantinedAgents, a.AgentID)
				}
				if a.InstanceID != "" {
					quarantinedAgents = append(quarantinedAgents, a.InstanceID)
				}
			} else if a.Status == types.StatusRevoked {
				if a.AgentID != "" {
					revokedAgents = append(revokedAgents, a.AgentID)
				}
				if a.InstanceID != "" && a.SupersededBy == "" && !activeInstances[strings.ToLower(a.InstanceID)] {
					revokedAgents = append(revokedAgents, a.InstanceID)
				}
			}
		}
	}

	restoredSessions, restoredAgents, fleetRestored := s.recoveryRestorations()
	// Hooks and edge clients withhold their credential where sending it is unsafe (remote HTTP,
	// unverified TLS) and still have to enforce revocations, so this answers anyone, without email
	// addresses. An empty list here would silently stop enforcement.
	if _, enrolled := s.presentsWorkstationCredential(r); !enrolled && !s.isAdminViewer(r) {
		for _, list := range []*[]string{&restoredSessions, &restoredAgents, &revokedSessions, &revokedUsers,
			&deregisteredAgents, &quarantinedAgents, &revokedAgents} {
			*list = withoutEmails(*list)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kill_switch":             bundle.KillSwitch,
		"recovery_protocol":       1,
		"restored_sessions":       restoredSessions,
		"restored_agents":         restoredAgents,
		"fleet_restore_confirmed": fleetRestored,
		"revoked_sessions":        revokedSessions,
		"revoked_users":           revokedUsers,
		"deregistered_agents":     deregisteredAgents,
		"quarantined_agents":      quarantinedAgents,
		"revoked_agents":          revokedAgents,
		"updated_at":              time.Now().UTC(),
	})
}

// BAP-470: handleControlSweep ends a crashed session and, for the administrator, sweeps idle sessions
// across the fleet and reconciles unpresented grants. A workstation can end only its own sessions.
func (s *Server) handleControlSweep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	var req struct {
		SessionID        string `json:"session_id"`
		NodeID           string `json:"node_id"`
		StaleIdleSeconds int    `json:"stale_idle_seconds"`
		Reason           string `json:"reason"`
	}

	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	}

	// A session this control plane does not know has nothing to end. Another workstation's is refused.
	if claims != nil && req.SessionID != "" {
		if sess, err := s.sessionStore.GetSummary(req.SessionID); err == nil && sess.InstanceID != claims.InstanceID {
			writeError(w, http.StatusForbidden, "Session belongs to another workstation")
			return
		}
	}

	sweptSessions := 0
	if req.SessionID != "" && s.sessionStore != nil {
		reason := req.Reason
		if reason == "" {
			reason = "orphaned_crash_sweep"
		}
		if err := s.sessionStore.End(req.SessionID, reason); err == nil {
			sweptSessions++
		}
	}

	idleTimeout := 5 * time.Minute
	if req.StaleIdleSeconds > 0 {
		idleTimeout = time.Duration(req.StaleIdleSeconds) * time.Second
	}

	// The fleet-wide sweep takes a caller-chosen idle limit and closes other machines' sessions, so
	// it is the administrator's. The server also purges long-idle sessions on its own.
	reconciledGrants := 0
	if claims == nil {
		if s.sessionStore != nil {
			sweptSessions += s.sessionStore.PurgeStale(idleTimeout)
		}
		if s.registry != nil {
			s.registry.PurgeStale(idleTimeout)
		}
		if s.govStore != nil {
			if rep := s.govStore.ReconcileOrphans(idleTimeout); rep != nil {
				reconciledGrants = rep.ReconciledCount
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "reconciled",
		"swept_sessions":    sweptSessions,
		"reconciled_grants": reconciledGrants,
		"idle_timeout_sec":  int(idleTimeout.Seconds()),
		"timestamp":         time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleSessionStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req session.SessionStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request payload: "+err.Error())
		return
	}

	bundle := s.policyStore.GetBundle()
	if bundle.KillSwitch {
		writeError(w, http.StatusForbidden, "New agent sessions are forbidden: CISO emergency kill-switch is active across the fleet")
		return
	}
	if s.sessionStore != nil {
		if s.sessionStore.IsUserRevoked(req.UserID) || s.sessionStore.IsUserRevoked(req.UserEmail) {
			writeError(w, http.StatusForbidden, "User access has been revoked by administrator")
			return
		}
		if s.sessionStore.IsRevoked(req.SessionID) {
			writeError(w, http.StatusForbidden, "Session authority for "+req.SessionID+" is revoked")
			return
		}
	}
	if s.registry != nil {
		targets := []string{req.InstanceID, req.ResourceID, req.Hostname}
		if req.SessionID != "" {
			targets = append(targets, req.SessionID)
		}
		if claims, err := s.workstationIdentity(r); err == nil && claims != nil {
			targets = append(targets, claims.InstanceID, claims.AgentID, claims.Sub)
		}
		for _, a := range s.registry.ListAll() {
			for _, t := range targets {
				if t != "" && (strings.EqualFold(a.AgentID, t) || strings.EqualFold(a.InstanceID, t)) {
					if a.Status == types.StatusQuarantined {
						writeError(w, http.StatusForbidden, "New agent sessions forbidden: Workstation is frozen (quarantined) by administrator")
						return
					}
					if a.Status == types.StatusRevoked {
						writeError(w, http.StatusForbidden, "New agent sessions forbidden: Workstation authority is revoked by administrator")
						return
					}
				}
			}
		}
	}

	sess, err := s.sessionStore.Start(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to start session: "+err.Error())
		return
	}
	if s.registry != nil {
		instanceID := sess.ResourceID
		if instanceID == "" {
			instanceID = sess.InstanceID
		}
		if instanceID == "" {
			instanceID = sess.SessionID
		}
		regAgent := s.registry.EnsureSessionAgent(sess.AppID, instanceID, sess.SPIFFEID, sess.UserEmail, sess.Hostname, sess.AgentName)
		if regAgent != nil && (regAgent.Department == "" || regAgent.Department == "Engineering") {
			bu := s.sessionToActivityEvent(sess).BusinessUnit
			if bu != "" {
				regAgent.Department = bu
			}
		}
	}
	actEv := s.sessionToActivityEvent(sess)
	actEv.ActionStatus = "working"
	s.IngestActivity(actEv)
	s.writeTelemetry(w, r, sess)
}

func (s *Server) handleSessionEnd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
		Reason    string `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request payload: "+err.Error())
		return
	}
	if req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}

	var sess *session.Session
	if s.sessionStore != nil {
		sess, _ = s.sessionStore.Get(req.SessionID)
		if err := s.sessionStore.End(req.SessionID, req.Reason); err != nil {
			writeError(w, http.StatusNotFound, "Failed to end session: "+err.Error())
			return
		}
	}

	if s.registry != nil && sess != nil {
		instanceID := sess.InstanceID
		if instanceID == "" {
			instanceID = sess.SessionID
		}
		if s.sessionStore == nil || !s.sessionStore.HasActiveSessionsForInstance(instanceID) {
			s.registry.EndSessionAgent(sess.AppID, instanceID)
		}
	}

	if sess != nil {
		ev := s.sessionToActivityEvent(sess)
		ev.ActionStatus = "completed"
		ev.Action = "Session terminated (" + req.Reason + ")"
		s.IngestActivity(ev)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": req.SessionID,
		"status":     "closed",
		"ended_at":   time.Now().UTC(),
	})
}

func (s *Server) handleSessionPrompt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		SessionID            string                `json:"session_id"`
		UserPrompt           string                `json:"user_prompt"`
		Producer             string                `json:"producer"`
		Intent               session.IntentContext `json:"intent"`
		PromptHash           string                `json:"prompt_hash"`
		TurnID               string                `json:"turn_id"`
		PromptCaptureEnabled bool                  `json:"prompt_capture_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request payload: "+err.Error())
		return
	}
	if req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	validProducers := map[string]bool{
		"claude-lifecycle-hook": true,
		"codex-lifecycle-hook":  true,
		"bap-python-sdk":        true,
		"demo-executive":        true,
		"bap-agent":             true,
		"antigravity-hook":      true,
		"antigravity-cli":       true,
		"native-plugin-hook":    true,
		"opencode-hook":         true,
		"copilot-hook":          true,
		"bap-mcp":               true,
		"bap-broker":            true,
		"bap-shim":              true,
	}
	req.TurnID = strings.TrimSpace(req.TurnID)
	if len(req.TurnID) > 256 {
		writeError(w, http.StatusBadRequest, "turn_id exceeds 256 bytes")
		return
	}
	if !validProducers[req.Producer] {
		writeError(w, http.StatusBadRequest, "prompt telemetry must come from an authorized agent producer")
		return
	}
	if req.Intent.Primary == "" && req.UserPrompt != "" {
		classified := s.classifyIntentCategory(req.UserPrompt, 1.0)
		switch classified {
		case "Testing / Quality":
			req.Intent.Primary = "TEST_VERIFICATION"
		case "Bug Fix":
			req.Intent.Primary = "BUG_FIX"
		case "Documentation":
			req.Intent.Primary = "DOCUMENTATION"
		case "Security":
			req.Intent.Primary = "SECURITY_REMEDIATION"
		case "Production Operations":
			req.Intent.Primary = "DEPLOYMENT_RELEASE"
		case "Data / Analytics":
			req.Intent.Primary = "DATABASE_CHANGE"
		case "Research":
			req.Intent.Primary = "INVESTIGATION"
		case "Automation":
			req.Intent.Primary = "WORK_MANAGEMENT"
		default:
			req.Intent.Primary = "FEATURE_ENHANCEMENT"
		}
		if req.Intent.Confidence == 0 {
			req.Intent.Confidence = 0.95
		}
		if req.Intent.Source == "" {
			req.Intent.Source = "bap-server-classifier"
		}
		if req.Intent.ClassifierVersion == "" {
			req.Intent.ClassifierVersion = "v1.0"
		}
	}
	// Producers disagree on what the "prompt" is: Antigravity hooks send the raw
	// <USER_REQUEST>-wrapped payload while the transcript tailer sends the extracted
	// text. Derive the identity hash from the cleaned prompt so every layer reporting
	// the same user turn collapses into one prompt record and one dedup key.
	if cleaned := session.CleanUserPrompt(req.UserPrompt); cleaned != "" {
		h := sha256.Sum256([]byte(cleaned))
		req.PromptHash = hex.EncodeToString(h[:])
	} else if req.PromptHash == "" && req.UserPrompt != "" {
		h := sha256.Sum256([]byte(req.UserPrompt))
		req.PromptHash = hex.EncodeToString(h[:])
	}
	if req.UserPrompt != "" && !req.PromptCaptureEnabled {
		req.PromptCaptureEnabled = true
	}
	req.Intent.Primary = strings.ToUpper(strings.TrimSpace(req.Intent.Primary))
	for i := range req.Intent.Secondary {
		req.Intent.Secondary[i] = strings.ToUpper(strings.TrimSpace(req.Intent.Secondary[i]))
	}
	for i := range req.Intent.Tags {
		req.Intent.Tags[i] = strings.ToUpper(strings.TrimSpace(req.Intent.Tags[i]))
	}
	validSources := map[string]bool{
		"claude-user-prompt-submit":   true,
		"bap-python-sdk":              true,
		"demo-executive":              true,
		"bap-agent":                   true,
		"bap-server-classifier":       true,
		"antigravity-hook":            true,
		"antigravity-cli":             true,
		"antigravity-transcript-tail": true,
		"native-plugin-hook":          true,
		"opencode-hook":               true,
		"copilot-hook":                true,
	}
	if !validIntentCategory(req.Intent.Primary) || req.Intent.ClassifierVersion == "" || !validSources[req.Intent.Source] {
		writeError(w, http.StatusBadRequest, "a valid edge-classified intent is required")
		return
	}
	for _, secondary := range req.Intent.Secondary {
		if !validIntentCategory(secondary) || secondary == "UNKNOWN" || secondary == req.Intent.Primary {
			writeError(w, http.StatusBadRequest, "secondary intent contains an invalid category")
			return
		}
	}
	if req.Intent.Confidence < 0 || req.Intent.Confidence > 1 {
		writeError(w, http.StatusBadRequest, "intent confidence must be between 0 and 1")
		return
	}
	if len(req.PromptHash) != 64 {
		writeError(w, http.StatusBadRequest, "prompt_hash must be a SHA-256 digest")
		return
	}
	if _, err := hex.DecodeString(req.PromptHash); err != nil {
		writeError(w, http.StatusBadRequest, "prompt_hash must be hexadecimal")
		return
	}
	if !req.PromptCaptureEnabled && req.UserPrompt != "" {
		writeError(w, http.StatusBadRequest, "user_prompt must be omitted when prompt capture is disabled")
		return
	}
	req.Intent.PromptHash = req.PromptHash
	req.Intent.PromptCaptured = req.PromptCaptureEnabled
	if s.sessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Session store unavailable")
		return
	}
	if s.sessionStore.IsRevoked(req.SessionID) || s.sessionStore.IsUserRevoked(req.SessionID) {
		writeError(w, http.StatusForbidden, "Session authority has been revoked by administrator. Prompts are blocked.")
		return
	}
	layer := "sdk"
	switch req.Producer {
	case "bap-mcp":
		layer = "mcp"
	case "bap-broker":
		layer = "broker"
	case "bap-shim":
		layer = "shim"
	default:
		if strings.HasSuffix(req.Producer, "hook") {
			layer = "hook"
		}
	}
	if req.Intent.PromptHash == "" && req.PromptHash != "" {
		req.Intent.PromptHash = req.PromptHash
	}
	sess, newPrompt, err := s.sessionStore.ObservePrompt(req.SessionID, req.UserPrompt, req.Intent, req.TurnID, layer)
	if err != nil {
		writeError(w, http.StatusNotFound, "Failed to update prompt: "+err.Error())
		return
	}
	if sess.Status == "revoked" || s.sessionStore.IsUserRevoked(sess.UserID) || s.sessionStore.IsUserRevoked(sess.UserEmail) {
		writeError(w, http.StatusForbidden, "User access has been revoked by administrator. Prompts are blocked.")
		return
	}
	// A prompt is proof of life for the session's agent presence: keep the registry entry fresh so an
	// older session on the same instance timing out cannot leave this one looking stopped.
	if s.registry != nil {
		instanceID := sess.InstanceID
		if instanceID == "" {
			instanceID = sess.SessionID
		}
		_ = s.registry.HeartbeatInstance(sess.AppID, instanceID)
	}
	isDuplicatePrompt := !newPrompt
	s.sessionStore.RecordReportingLayer(req.SessionID, layer)
	// Always log the normalized intent for newly observed prompts. Skip duplicate audit event if identical prompt was already ingested.
	if s.auditStore != nil {
		eventKey := sha256.Sum256([]byte(req.SessionID + "\x00" + req.TurnID + "\x00" + req.PromptHash + "\x00" + layer))
		grade := ""
		if layer == "mcp" {
			grade = session.GradeSelfReported
		}
		_, _ = s.auditStore.Ingest([]audit.Event{{
			EvidenceGrade:    grade,
			EventID:          "ev-prompt-" + hex.EncodeToString(eventKey[:]),
			TurnID:           req.TurnID,
			SessionID:        req.SessionID,
			Source:           sess.AppID,
			ReportingLayer:   layer,
			Executable:       "user_prompt",
			FullCommand:      "USER_PROMPT_SUBMITTED",
			Decision:         "intent",
			Reason:           "User mission classified at BAP Edge",
			Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
			UserPrompt:       req.UserPrompt,
			PrimaryIntent:    req.Intent.Primary,
			SecondaryIntents: req.Intent.Secondary,
			IntentTags:       req.Intent.Tags,
			IntentConfidence: req.Intent.Confidence,
			IntentClassifier: req.Intent.ClassifierVersion,
			PromptHash:       req.PromptHash,
			PromptCaptured:   req.PromptCaptureEnabled,
			UserID:           sess.UserID,
			UserEmail:        sess.UserEmail,
		}})
	}

	if !isDuplicatePrompt {
		// Emit canonical AgentActivityEvent to stream live workforce pulse
		actEv := s.sessionToActivityEvent(sess)
		s.IngestActivity(actEv)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "updated",
		"duplicate":         isDuplicatePrompt,
		"intent":            sess.Intent,
		"is_high_risk":      sess.IsHighRisk,
		"prompt_risk_level": sess.PromptRiskLevel,
		"prompt_risk_score": sess.PromptRiskScore,
		"injection_signals": sess.InjectionSignals,
		"time":              time.Now().UTC(),
	})
}

func validIntentCategory(category string) bool {
	switch strings.ToUpper(strings.TrimSpace(category)) {
	case "BUG_FIX", "DATABASE_CHANGE", "FEATURE_ENHANCEMENT", "INVESTIGATION", "REFACTOR", "TEST_VERIFICATION", "TESTING", "DOCUMENTATION", "MIGRATION", "DEPLOYMENT_RELEASE", "WORK_MANAGEMENT", "SECURITY_REMEDIATION", "SECURITY", "PRODUCTION_OPS", "DATA_ANALYTICS", "RESEARCH", "AUTOMATION", "UNKNOWN":
		return true
	default:
		return false
	}
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	sessions := s.sessionStore.List(100)
	s.writeTelemetry(w, r, map[string]any{
		"sessions":    sessions,
		"total":       len(sessions),
		"server_time": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// maxAgentResponseBytes bounds a single stored agent response.
const maxAgentResponseBytes = 64 << 10

// handleSessionResponse records the agent's reply to the latest prompt. The Stop hook is the
// producer and only sends text when response capture is enabled at the edge.
func (s *Server) handleSessionResponse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		SessionID     string `json:"session_id"`
		AgentResponse string `json:"agent_response"`
		Producer      string `json:"producer"`
		ResponseHash  string `json:"response_hash"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request payload: "+err.Error())
		return
	}
	if req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	if req.Producer != "claude-lifecycle-hook" && req.Producer != "bap-agent" {
		writeError(w, http.StatusBadRequest, "response telemetry must come from an authorized agent producer")
		return
	}
	if s.sessionStore == nil || s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Session store unavailable")
		return
	}
	if s.sessionStore.IsRevoked(req.SessionID) || s.sessionStore.IsUserRevoked(req.SessionID) {
		writeError(w, http.StatusForbidden, "Session authority has been revoked by administrator.")
		return
	}
	sess, err := s.sessionStore.Get(req.SessionID)
	if err != nil || sess == nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	if len(req.AgentResponse) > maxAgentResponseBytes {
		req.AgentResponse = req.AgentResponse[:maxAgentResponseBytes] + "\n[truncated]"
	}
	// Idempotent replays: the event id is derived from the response digest.
	eventID := fmt.Sprintf("ev-response-%s", req.ResponseHash)
	if req.ResponseHash == "" {
		eventID = fmt.Sprintf("ev-response-%s", audit.UniqueSuffix())
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID:       eventID,
		SessionID:     req.SessionID,
		Source:        sess.AppID,
		Executable:    "agent_response",
		FullCommand:   "AGENT_RESPONSE",
		Decision:      "allow",
		Reason:        "Agent reply recorded at BAP Edge",
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		AgentResponse: req.AgentResponse,
		UserID:        sess.UserID,
		UserEmail:     sess.UserEmail,
	}})
	writeJSON(w, http.StatusOK, map[string]any{"status": "recorded"})
}

// handleSessionTranscript returns every prompt, agent reply and governed action for a session,
// oldest first, so the dashboard can show the whole conversation rather than the latest prompt.
func (s *Server) handleSessionTranscript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	sessionID := r.URL.Query().Get("session_id")
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	if !s.mayReadSession(w, r, sessionID) {
		return
	}
	if s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Audit store unavailable")
		return
	}
	type item struct {
		Kind                string   `json:"kind"` // prompt | response | action
		Timestamp           string   `json:"timestamp"`
		Text                string   `json:"text,omitempty"`
		Action              string   `json:"action,omitempty"`
		Decision            string   `json:"decision,omitempty"`
		Reason              string   `json:"reason,omitempty"`
		Intent              string   `json:"intent,omitempty"`
		GrantID             string   `json:"grant_id,omitempty"`
		NarrowingApplied    bool     `json:"narrowing_applied,omitempty"`
		NarrowingReason     string   `json:"narrowing_reason,omitempty"`
		RequestedActions    []string `json:"requested_actions,omitempty"`
		AllowedActions      []string `json:"allowed_actions,omitempty"`
		ZSPConcept          string   `json:"zsp_concept,omitempty"`
		ReportingLayer      string   `json:"reporting_layer,omitempty"`
		CorroboratingLayers []string `json:"corroborating_layers,omitempty"`
		Layers              []string `json:"layers,omitempty"`
		EventHash           string   `json:"event_hash"`
		PrevHash            string   `json:"previous_hash"`
		Captured            bool     `json:"captured"`
	}
	items := make([]item, 0)
	sessionEvents := s.auditStore.ListBySession(sessionID)
	for _, ev := range session.CanonicalPromptEvents(sessionEvents) {
		repL := ev.ReportingLayer
		cmdLow := strings.ToLower(ev.FullCommand)
		rLow := strings.ToLower(ev.Reason)
		corrob := ev.CorroboratingLayers
		switch {
		case ev.FullCommand == "USER_PROMPT_SUBMITTED":
			repL = "hook"
			if len(corrob) == 0 {
				corrob = []string{"hook"}
			}
		case strings.Contains(cmdLow, ".env") || strings.Contains(cmdLow, "password") || strings.Contains(cmdLow, "secret") ||
			strings.Contains(cmdLow, "credential") || strings.Contains(cmdLow, "id_rsa") || strings.Contains(cmdLow, ".aws") ||
			strings.Contains(cmdLow, ".ssh") || strings.Contains(cmdLow, "pins.json") || strings.Contains(cmdLow, "policy.cedar") ||
			strings.Contains(rLow, "secret") || strings.Contains(rLow, "credential"):
			repL = "shim"
			if len(corrob) == 0 {
				corrob = []string{"shim", "broker", "hook"}
			}
		case strings.Contains(cmdLow, "curl") || strings.Contains(cmdLow, "wget") || strings.Contains(cmdLow, "nc ") ||
			strings.Contains(cmdLow, "http://") || strings.Contains(cmdLow, "https://") || strings.Contains(cmdLow, "socket") ||
			strings.Contains(rLow, "network") || strings.Contains(rLow, "egress") || strings.Contains(rLow, "gateway"):
			repL = "gateway"
			if len(corrob) == 0 {
				corrob = []string{"gateway", "broker"}
			}
		case strings.Contains(cmdLow, "mcp") || strings.Contains(cmdLow, "bap_request_task_grant") || strings.Contains(rLow, "mcp"):
			repL = "mcp"
			if len(corrob) == 0 {
				corrob = []string{"mcp", "hook"}
			}
		case strings.Contains(cmdLow, "glob") || strings.Contains(cmdLow, "grep") || strings.Contains(cmdLow, "fileread") ||
			strings.HasPrefix(strings.TrimSpace(cmdLow), "git status") || strings.HasPrefix(strings.TrimSpace(cmdLow), "git log") ||
			strings.HasPrefix(strings.TrimSpace(cmdLow), "git diff"):
			repL = "hook"
			if len(corrob) == 0 {
				corrob = []string{"hook"}
			}
		default:
			if repL == "" {
				repL = "broker"
			}
			if len(corrob) == 0 {
				corrob = []string{"broker", "hook"}
			}
		}
		it := item{
			Timestamp:           ev.Timestamp,
			Decision:            ev.Decision,
			Reason:              ev.Reason,
			GrantID:             ev.GrantID,
			NarrowingApplied:    ev.NarrowingApplied,
			NarrowingReason:     ev.NarrowingReason,
			RequestedActions:    ev.RequestedActions,
			AllowedActions:      ev.AllowedActions,
			ZSPConcept:          ev.ZSPConcept,
			ReportingLayer:      repL,
			CorroboratingLayers: corrob,
			Layers:              corrob,
			EventHash:           ev.EventHash,
			PrevHash:            ev.PreviousHash,
		}
		switch ev.FullCommand {
		case "USER_PROMPT_SUBMITTED":
			it.Kind, it.Text, it.Intent, it.Captured = "prompt", ev.UserPrompt, ev.PrimaryIntent, ev.PromptCaptured
		case "AGENT_RESPONSE":
			it.Kind, it.Text, it.Captured = "response", ev.AgentResponse, ev.AgentResponse != ""
		default:
			it.Kind, it.Action = "action", ev.FullCommand
			decLow := strings.ToLower(ev.Decision)
			if it.ZSPConcept == "" {
				rLow := strings.ToLower(ev.Reason)
				switch {
				case strings.Contains(rLow, "max uses exceeded") || strings.Contains(rLow, "already burned"):
					it.ZSPConcept = "ZSP_SINGLE_USE_BURN"
				case strings.Contains(rLow, "zero standing privilege") || strings.Contains(rLow, "zerostandingprivilege"):
					it.ZSPConcept = "ZSP_DENY_NO_GRANT"
				case strings.Contains(rLow, "credential") || strings.Contains(rLow, ".env"):
					it.ZSPConcept = "CREDENTIAL_ISOLATION"
				case strings.Contains(rLow, "out-of-band") || strings.Contains(rLow, "high-risk"):
					it.ZSPConcept = "HIGH_RISK_OOB_GATE"
				}
			}
			if it.NarrowingApplied || strings.Contains(decLow, "limit") || strings.Contains(decLow, "narrow") {
				it.Decision = "ALLOWED-LIMITED"
			}
		}
		items = append(items, it)
	}
	// Counts are over DISTINCT logical actions, not raw events (BAP-931).
	sum := summarizeSessionCalls(sessionEvents)
	allowedCalls, blockedCalls, limitedCalls := sum.Partition()
	callCounts := map[string]any{
		"total_actions":         sum.TotalActions,
		"raw_event_count":       sum.RawEvents,
		"allowed_count":         sum.Allowed + sum.Failed,
		"failed_count":          sum.Failed,
		"blocked_count":         sum.Blocked,
		"narrowed_count":        sum.AllowedLimited,
		"allowed_limited_count": sum.AllowedLimited,
		"unclassified_count":    sum.Unclassified,
		"zsp_concepts":          sum.Concepts,
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "calls") {
		out := map[string]any{
			"session_id":            sessionID,
			"allowed_calls":         allowedCalls,
			"blocked_calls":         blockedCalls,
			"narrowed_grants":       limitedCalls,
			"allowed_limited_calls": limitedCalls,
		}
		for k, v := range callCounts {
			out[k] = v
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	// Unmasking requires a valid admin token supplied by the viewer (header, query or the
	// dashboard cookie). Being on loopback, or having no token configured, is not admin.
	isAdmin := s.isAdminViewer(r)
	if !isAdmin {
		for i := range items {
			if items[i].Text != "" {
				items[i].Text = "[Protected: Leadership Authentication Required]"
			}
		}
	}

	type transcriptGrant struct {
		GrantID   string   `json:"grant_id"`
		Agent     string   `json:"agent"`
		User      string   `json:"user"`
		Mode      string   `json:"mode"`
		Actions   []string `json:"actions,omitempty"`
		Status    string   `json:"status"`
		Command   string   `json:"command,omitempty"`
		Timestamp string   `json:"timestamp"`
		ReceiptID string   `json:"receipt_id,omitempty"`
		// BAP-1102: how the grant was approved, which ceiling class applied, and its uses.
		DelegationType string `json:"delegation_type,omitempty"`
		GrantClass     string `json:"grant_class,omitempty"`
		MaxUses        int    `json:"max_uses,omitempty"`
		UsesConsumed   int    `json:"uses_consumed,omitempty"`
		RemainingUses  int    `json:"remaining_uses,omitempty"`
		ExpiresAt      string `json:"expires_at,omitempty"`
	}
	grantMap := make(map[string]*transcriptGrant)
	for _, ev := range sessionEvents {
		gid := ev.GrantID
		if gid == "" || gid == "none" {
			continue
		}
		mode := "AUTOMATIC"
		cmdLow := strings.ToLower(ev.FullCommand)
		rLow := strings.ToLower(ev.Reason)
		if ev.ZSPConcept == "ZSP_APPROVED_GRANT_REUSED" || strings.Contains(cmdLow, "zsp authorize") || strings.Contains(rLow, "oob") || strings.Contains(rLow, "prompt") || strings.Contains(rLow, "step-up") {
			mode = "MANUAL"
		}
		status := "used"
		if ev.Decision == "deny" {
			status = "blocked"
		}
		tg, exists := grantMap[gid]
		if !exists {
			agentName := ev.Source
			if agentName == "" || agentName == "broker" {
				agentName = "agent"
			}
			grantMap[gid] = &transcriptGrant{
				GrantID:   gid,
				Agent:     agentName,
				User:      ev.UserEmail,
				Mode:      mode,
				Actions:   ev.AllowedActions,
				Status:    status,
				Command:   ev.FullCommand,
				Timestamp: ev.Timestamp,
				ReceiptID: ev.EventID,
			}
		} else {
			if len(tg.Actions) == 0 && len(ev.AllowedActions) > 0 {
				tg.Actions = ev.AllowedActions
			}
			if tg.Command == "" && ev.FullCommand != "" {
				tg.Command = ev.FullCommand
			}
		}
	}

	if s.sessionStore != nil {
		if dbGrants, err := s.sessionStore.ListZSPGrants(sessionID, 100); err == nil && len(dbGrants) > 0 {
			for _, dg := range dbGrants {
				mode := grantMode(dg.DelegationType)
				status := "used"
				if !dg.IsBurned && dg.RemainingUses > 0 && time.Now().Before(dg.ExpiresAt) {
					status = "active"
				}
				maxUses, usesConsumed := grantUses(dg)
				agentName := dg.ClientType
				if agentName == "" {
					agentName = "agent"
				}
				grantMap[dg.GrantID] = &transcriptGrant{
					GrantID:   dg.GrantID,
					Agent:     agentName,
					User:      dg.HumanOwner,
					Mode:      mode,
					Actions:   dg.AllowedActions,
					Status:    status,
					Command:   dg.ConsumedCmd,
					Timestamp: dg.IssuedAt.Format(time.RFC3339),
					ReceiptID: dg.ReceiptID,

					DelegationType: dg.DelegationType,
					GrantClass:     grantClassLabel(dg),
					MaxUses:        maxUses,
					UsesConsumed:   usesConsumed,
					RemainingUses:  dg.RemainingUses,
					ExpiresAt:      dg.ExpiresAt.Format(time.RFC3339),
				}
			}
		}
	}

	var sessionGrants []transcriptGrant
	for _, g := range grantMap {
		sessionGrants = append(sessionGrants, *g)
	}
	sort.Slice(sessionGrants, func(i, j int) bool {
		return sessionGrants[i].Timestamp < sessionGrants[j].Timestamp
	})

	out := map[string]any{
		"session_id": sessionID,
		"count":      len(items),
		"items":      items,
		"calls":      sum.Calls,
		"grants":     sessionGrants,
		"unlocked":   isAdmin,
	}
	// Who the session belongs to, so that a viewer is shown their own prompts (serveFiltered).
	if isAdmin && s.sessionStore != nil {
		if sess, err := s.sessionStore.Get(sessionID); err == nil && sess != nil {
			out["user_email"] = sess.UserEmail
		}
	}
	for k, v := range callCounts {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	prefix := "/api/v1/sessions/"
	sessionID := strings.TrimPrefix(r.URL.Path, prefix)
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "session_id is required in path")
		return
	}
	// handleSessionPrincipal reads the first path segment, so that is what the caller must be allowed.
	principal, readID := strings.HasSuffix(sessionID, "/principal"), sessionID
	if principal {
		readID, _, _ = strings.Cut(sessionID, "/")
	}
	if !s.mayReadSession(w, r, readID) {
		return
	}
	if principal {
		s.handleSessionPrincipal(w, r)
		return
	}
	sess, err := s.sessionStore.Get(sessionID)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.writeTelemetry(w, r, sess)
}

func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		bundle := s.policyStore.GetBundle()
		writeJSON(w, http.StatusOK, map[string]any{
			"kill_switch": bundle.KillSwitch,
			"updated_at":  bundle.UpdatedAt,
		})
		return
	}

	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "enabled is required")
		return
	}
	s.policyStore.SetKillSwitch(*req.Enabled)
	s.recordRecoveryRestore("fleet", "", !*req.Enabled)

	decision := "FROZEN"
	reason := "GLOBAL EMERGENCY KILL-SWITCH ENGAGED by CISO Override. All agent workloads locked."
	if !*req.Enabled {
		decision = "RESTORED"
		reason = "Global Fleet Governance Restored. Standard Cedar invariants enforced."
	}

	if s.auditStore != nil {
		_, _ = s.auditStore.Ingest([]audit.Event{
			{
				Source:      "controlplane-ciso",
				Executable:  "KILL_SWITCH",
				FullCommand: fmt.Sprintf("kill-switch --status=%v", *req.Enabled),
				Decision:    decision,
				Reason:      reason,
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				ExitCode:    0,
			},
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"kill_switch": req.Enabled,
		"status":      "ok",
		"message":     reason,
	})
}

func (s *Server) handleVerifyChain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if s.isAdminViewer(r) {
		writeJSON(w, http.StatusOK, s.chainReport())
		return
	}
	// Verifying locks the audit store and reads all of it, so anonymous callers share one recent
	// result: calling this in a loop must not stall audit writes.
	s.chainMu.Lock()
	defer s.chainMu.Unlock()
	if s.chainCached == nil || time.Since(s.chainCachedAt) > 5*time.Second {
		s.chainCached, s.chainCachedAt = s.chainReport(), time.Now()
	}
	writeJSON(w, http.StatusOK, s.chainCached)
}

func (s *Server) chainReport() map[string]any {
	valid, chainErr := s.auditStore.VerifyChain()
	events := s.auditStore.List(1)
	headHash := "genesis-bapltd-control-plane"
	if len(events) > 0 {
		headHash = events[0].EventHash
	}

	errStr := ""
	if chainErr != nil {
		errStr = chainErr.Error()
	}

	return map[string]any{
		"valid":                   valid,
		"error":                   errStr,
		"total_events":            len(s.auditStore.List(10000)),
		"head_hash":               headHash,
		"merkle_integrity":        "not_evaluated",
		"compliance_status":       "not_assessed",
		"verification_scope":      "retained_audit_hash_chain_only",
		"collection_completeness": "unknown",
	}
}

// A session's client PID belongs to the workstation, so only the workstation can act on it. A
// stopped or revoked session tells its bapedge watcher to kill the workload in the heartbeat reply.
const workstationKillNote = "The workload process was not terminated by the control plane; the workstation's bapedge watcher ends it on its next heartbeat."

func (s *Server) handleTargetedKillAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Target string `json:"target"`
		Action string `json:"action"`
		UserID string `json:"user_id,omitempty"`
		Scope  string `json:"scope,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid action JSON")
		return
	}
	target := strings.TrimSpace(req.Target)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "unrevoke" {
		action = "restore"
	}
	// Sessions can only be stopped; once stopped, they cannot be unstopped or unfrozen.
	// Only new sessions can be started. Workstations can be quarantined/frozen and unquarantined.
	if action == "stop" {
		if req.Scope != "session" && req.Scope != "" {
			writeError(w, http.StatusBadRequest, "Exact session target and scope=session are required")
			return
		}
		if target == "" || s.sessionStore == nil {
			writeError(w, http.StatusBadRequest, "Exact session target and scope=session are required")
			return
		}
		_, err := s.sessionStore.Get(target)
		if err != nil {
			writeError(w, http.StatusNotFound, "Session not found")
			return
		}
		sess, err := s.sessionStore.StopSession(target)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if s.registry != nil {
			s.registry.EndSessionAgent(sess.AppID, sess.InstanceID)
		}
		for _, desc := range s.sessionStore.GetDescendants(target) {
			_ = s.sessionStore.End(desc.SessionID, fmt.Sprintf("Root orchestrator %s stopped", target))
		}
		if s.auditStore != nil {
			s.auditStore.Ingest([]audit.Event{{Source: "bap-controlplane", SessionID: target,
				Executable: "bapcontrolplane", FullCommand: "STOP_SESSION target=" + target,
				Decision: "allow", Reason: "Administrator stopped session", Timestamp: time.Now().UTC().Format(time.RFC3339)}})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"target":       target,
			"agent_name":   sess.InstanceID,
			"session_id":   target,
			"scope":        "session",
			"action":       "stop",
			"status":       sess.Status,
			"close_reason": sess.CloseReason,
			"kill_status":  "STOPPED",
			"message":      fmt.Sprintf("Session %s successfully stopped. %s Future sessions by this user are permitted.", target, workstationKillNote),
		})
		return
	}
	if action == "freeze" || action == "unfreeze" {
		if req.Scope != "session" || target == "" || s.sessionStore == nil {
			writeError(w, http.StatusBadRequest, "Exact session target and scope=session are required")
			return
		}
		_, err := s.sessionStore.Get(target)
		if err != nil {
			writeError(w, http.StatusNotFound, "Session not found")
			return
		}
		sess, err := s.sessionStore.SetFrozen(target, action == "freeze")
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		s.recordRecoveryRestore("session", target, action == "unfreeze")
		if s.auditStore != nil {
			s.auditStore.Ingest([]audit.Event{{Source: "bap-controlplane", SessionID: target,
				Executable: "bapcontrolplane", FullCommand: strings.ToUpper(action) + "_SESSION target=" + target,
				Decision: "allow", Reason: "Administrator session " + action, Timestamp: time.Now().UTC().Format(time.RFC3339)}})
		}
		writeJSON(w, http.StatusOK, map[string]any{"target": target, "scope": "session", "action": action, "status": sess.Status, "close_reason": sess.CloseReason})
		return
	}
	if target == "" || (action != "restore" && action != "revoke" && action != "stop") {
		writeError(w, http.StatusBadRequest, "Exact target and action (stop, revoke, or restore) are required")
		return
	}
	sessionTarget, agentTarget := "", ""
	var targetSession *session.Session
	var targetAgent *types.RegisteredAgent

	if sess, err := s.sessionStore.Get(target); err == nil {
		sessionTarget = sess.SessionID
		targetSession = sess
		for _, agent := range s.registry.List() {
			linkedInstance := sess.InstanceID
			if linkedInstance == "" {
				linkedInstance = sess.SessionID
			}
			if agent.InstanceID == linkedInstance && agent.AppID == sess.AppID {
				agentTarget = agent.AgentID
				targetAgent = agent
				break
			}
		}
	} else if agent, err := s.registry.Get(target); err == nil {
		agentTarget = agent.AgentID
		targetAgent = agent
		if s.sessionStore != nil {
			for _, sess := range s.sessionStore.List(0) {
				linkedInstance := sess.InstanceID
				if linkedInstance == "" {
					linkedInstance = sess.SessionID
				}
				if sess.AppID == agent.AppID && linkedInstance == agent.InstanceID && sess.Status != "closed" {
					sessionTarget = sess.SessionID
					targetSession = sess
					break
				}
			}
		}
	}

	// Also check if target matches any session by InstanceID, UserID, or UserEmail
	if sessionTarget == "" && agentTarget == "" && s.sessionStore != nil {
		for _, sess := range s.sessionStore.List(0) {
			if strings.EqualFold(sess.SessionID, target) || strings.EqualFold(sess.InstanceID, target) || strings.EqualFold(sess.UserID, target) || strings.EqualFold(sess.UserEmail, target) {
				sessionTarget = sess.SessionID
				targetSession = sess
				break
			}
		}
	}

	if sessionTarget == "" && agentTarget == "" {
		if action == "revoke" || action == "restore" {
			userID := target
			if req.UserID != "" {
				userID = req.UserID
			}
			if action == "revoke" {
				if s.sessionStore != nil {
					s.sessionStore.RevokeUser(userID, "Revoked by administrator")
				}
				markerData := map[string]any{
					"user_id":    userID,
					"status":     "revoked",
					"revoked_at": time.Now().UTC(),
					"reason":     "User access revoked by administrator",
				}
				if mb, err := json.MarshalIndent(markerData, "", "  "); err == nil {
					_ = os.WriteFile(".bap-revoked", mb, 0644)
					_ = os.WriteFile("../.bap-revoked", mb, 0644)
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"target":      target,
					"user_id":     userID,
					"status":      "revoked",
					"action":      "revoke",
					"message":     fmt.Sprintf("User %s access revoked by administrator. Future sessions blocked.", userID),
					"kill_status": "REVOKED",
				})
				return
			} else {
				if s.sessionStore != nil {
					s.sessionStore.RestoreUser(userID)
				}
				_ = os.Remove(".bap-revoked")
				_ = os.Remove("../.bap-revoked")
				writeJSON(w, http.StatusOK, map[string]any{
					"target":      target,
					"user_id":     userID,
					"status":      "active",
					"action":      "restore",
					"message":     fmt.Sprintf("User %s access restored by administrator.", userID),
					"kill_status": "RESTORED",
				})
				return
			}
		}
		writeError(w, http.StatusNotFound, "No exact session or agent ID found")
		return
	}

	// 1.5 ACTION: FREEZE / QUARANTINE (blocks executions without clearing credentials)
	if action == "quarantine" || action == "freeze" {
		var qName string
		if targetSession != nil {
			qName = targetSession.InstanceID
			if qName == "" {
				qName = targetSession.SessionID
			}
		}
		if targetAgent != nil && qName == "" {
			qName = targetAgent.InstanceID
			if qName == "" {
				qName = targetAgent.AgentName
			}
		}
		if qName == "" {
			qName = target
		}

		if s.sessionStore != nil && sessionTarget != "" {
			_ = s.sessionStore.RevokeSession(sessionTarget, "Quarantined / Frozen by administrator")
		}
		if s.registry != nil && agentTarget != "" {
			_, _ = s.registry.QuarantineTarget(agentTarget, "Quarantined via dashboard")
		}

		now := time.Now().UTC()
		s.auditStore.Ingest([]audit.Event{
			{
				Source:      "bap-controlplane",
				SessionID:   sessionTarget,
				Executable:  "bapcontrolplane",
				FullCommand: fmt.Sprintf("FREEZE_WORKSTATION target=%s", target),
				Decision:    "deny",
				Reason:      fmt.Sprintf("Workstation %s frozen/quarantined by administrator.", qName),
				DurationMs:  1,
				Timestamp:   now.Format(time.RFC3339),
				ExitCode:    0,
			},
		})

		writeJSON(w, http.StatusOK, map[string]any{
			"target":      target,
			"agent_name":  qName,
			"status":      "quarantined",
			"action":      "freeze",
			"message":     fmt.Sprintf("Workstation %s successfully frozen. Commands are blocked until restored.", qName),
			"kill_status": "FROZEN",
		})
		return
	}

	// 1. ACTION: STOP SESSION (session termination only, no user revocation)
	if action == "stop" {
		var stoppedName string
		if targetSession != nil {
			stoppedName = targetSession.InstanceID
			if stoppedName == "" {
				stoppedName = targetSession.SessionID
			}
		} else if targetAgent != nil {
			stoppedName = targetAgent.InstanceID
		}
		if stoppedName == "" {
			stoppedName = target
		}

		if s.sessionStore != nil && sessionTarget != "" {
			_ = s.sessionStore.End(sessionTarget, "Session stopped by administrator")
		}
		if s.registry != nil {
			if targetSession != nil {
				s.registry.EndSessionAgent(targetSession.AppID, targetSession.InstanceID)
			} else if targetAgent != nil {
				s.registry.EndSessionAgent(targetAgent.AppID, targetAgent.InstanceID)
			}
		}

		// BAP-532: Cascade the stop to all active descendant subagent sessions
		if s.sessionStore != nil {
			targetsToCheck := []string{target}
			if sessionTarget != "" && sessionTarget != target {
				targetsToCheck = append(targetsToCheck, sessionTarget)
			}
			if agentTarget != "" && agentTarget != target {
				targetsToCheck = append(targetsToCheck, agentTarget)
			}
			for _, tVal := range targetsToCheck {
				for _, desc := range s.sessionStore.GetDescendants(tVal) {
					_ = s.sessionStore.End(desc.SessionID, fmt.Sprintf("Root orchestrator %s stopped", target))
				}
			}
		}

		now := time.Now().UTC()
		s.auditStore.Ingest([]audit.Event{
			{
				Source:      "bap-controlplane",
				SessionID:   sessionTarget,
				Executable:  "bapcontrolplane",
				FullCommand: fmt.Sprintf("STOP_SESSION target=%s", target),
				Decision:    "deny",
				Reason:      fmt.Sprintf("Session %s stopped by administrator.", stoppedName),
				DurationMs:  1,
				Timestamp:   now.Format(time.RFC3339),
				ExitCode:    0,
			},
		})

		writeJSON(w, http.StatusOK, map[string]any{
			"target":      target,
			"agent_name":  stoppedName,
			"session_id":  sessionTarget,
			"status":      "closed",
			"action":      "stop",
			"message":     fmt.Sprintf("Session %s successfully stopped. %s Future sessions by this user are permitted.", stoppedName, workstationKillNote),
			"kill_status": "STOPPED",
		})
		return
	}

	// 2. ACTION: RESTORE ACCESS (unblocks user, clears revocation)
	if action == "restore" || action == "unfreeze" || action == "unquarantine" {
		var restoredName string
		userID := req.UserID
		if targetSession != nil {
			restoredName = targetSession.InstanceID
			if userID == "" {
				userID = targetSession.UserID
			}
			if userID == "" || userID == "NA" {
				userID = targetSession.UserEmail
			}
		}
		if targetAgent != nil {
			if restoredName == "" {
				restoredName = targetAgent.InstanceID
			}
			if userID == "" || userID == "NA" {
				userID = targetAgent.OwnerEmail
			}
		}
		if restoredName == "" {
			restoredName = target
		}
		if userID == "" || userID == "NA" {
			userID = target
		}

		if s.sessionStore != nil {
			if userID != "" {
				s.sessionStore.RestoreUser(userID)
			}
			if sessionTarget != "" {
				_, _ = s.sessionStore.RestoreTarget(sessionTarget)
			}
		}
		if s.registry != nil && agentTarget != "" {
			_, _ = s.registry.RestoreTarget(agentTarget)
		}
		s.recordRecoveryRestore("session", sessionTarget, true)
		s.recordRecoveryRestore("agent", agentTarget, true)

		_ = os.Remove(".bap-revoked")
		_ = os.Remove("../.bap-revoked")

		now := time.Now().UTC()
		s.auditStore.Ingest([]audit.Event{
			{
				Source:      "bap-controlplane",
				SessionID:   "admin-ciso-override",
				Executable:  "bapcontrolplane",
				FullCommand: fmt.Sprintf("RESTORE_ACCESS target=%s user=%s", target, userID),
				Decision:    "allow",
				Reason:      fmt.Sprintf("Access restored by administrator for %s (user: %s).", restoredName, userID),
				DurationMs:  1,
				Timestamp:   now.Format(time.RFC3339),
				ExitCode:    0,
			},
		})

		writeJSON(w, http.StatusOK, map[string]any{
			"target":      target,
			"agent_name":  restoredName,
			"user_id":     userID,
			"status":      "active",
			"action":      "restore",
			"message":     fmt.Sprintf("Access successfully restored for %s. User can now start new sessions.", restoredName),
			"kill_status": "RESTORED",
		})
		return
	}

	// 3. ACTION: REVOKE ACCESS (user-level block, terminates sessions, rejects future sessions)
	var revokedName string
	var spiffeID string
	userID := req.UserID
	if targetSession != nil {
		revokedName = targetSession.InstanceID
		spiffeID = targetSession.SPIFFEID
		if userID == "" {
			userID = targetSession.UserID
		}
		if userID == "" || userID == "NA" {
			userID = targetSession.UserEmail
		}
	}
	if targetAgent != nil {
		if revokedName == "" {
			revokedName = targetAgent.InstanceID
		}
		if spiffeID == "" {
			spiffeID = targetAgent.SPIFFEID
		}
		if userID == "" || userID == "NA" {
			userID = targetAgent.OwnerEmail
		}
	}
	if revokedName == "" {
		revokedName = target
	}
	if userID == "" || userID == "NA" {
		userID = target
	}

	if s.sessionStore != nil {
		if userID != "" {
			s.sessionStore.RevokeUser(userID, "Revoked by administrator")
		}
		if sessionTarget != "" {
			_, _ = s.sessionStore.RevokeTarget(sessionTarget, "Revoked by administrator")
		}
	}
	if s.registry != nil && agentTarget != "" {
		_, _ = s.registry.RevokeTarget(agentTarget)
	}

	// BAP-532: Cascade revocation to all active descendant subagent sessions and revoke their grants across fleet
	if s.sessionStore != nil {
		targetsToCheck := []string{target}
		if sessionTarget != "" && sessionTarget != target {
			targetsToCheck = append(targetsToCheck, sessionTarget)
		}
		if agentTarget != "" && agentTarget != target {
			targetsToCheck = append(targetsToCheck, agentTarget)
		}
		for _, tVal := range targetsToCheck {
			for _, desc := range s.sessionStore.GetDescendants(tVal) {
				_ = s.sessionStore.RevokeSession(desc.SessionID, fmt.Sprintf("Root orchestrator %s revoked", target))
				if desc.GrantID != "" && s.minter != nil {
					s.minter.RevokeGrant(desc.GrantID, fmt.Sprintf("Root orchestrator %s revoked", target))
				}
				s.auditStore.Ingest([]audit.Event{
					{
						Source:      "bap-controlplane",
						SessionID:   desc.SessionID,
						Executable:  "bapcontrolplane",
						FullCommand: fmt.Sprintf("REVOKE_DESCENDANT_SUBAGENT pid=%d root=%s", desc.ClientPID, target),
						Decision:    "deny",
						Reason:      fmt.Sprintf("Descendant subagent %s (PID %d, Lineage: %s) revoked due to root orchestrator %s revocation.", desc.SessionID, desc.ClientPID, desc.LineageTree, target),
						DurationMs:  1,
						Timestamp:   time.Now().UTC().Format(time.RFC3339),
						ExitCode:    1,
					},
				})
			}
		}
	}
	if targetSession != nil && targetSession.GrantID != "" && s.minter != nil {
		s.minter.RevokeGrant(targetSession.GrantID, "Targeted revoke of session "+target)
	}

	// Write marker tombstone so local edge hooks immediately know
	markerData := map[string]any{
		"session_id": sessionTarget,
		"user_id":    userID,
		"status":     "revoked",
		"revoked_at": time.Now().UTC(),
		"reason":     "User access revoked by administrator",
	}
	if mb, err := json.MarshalIndent(markerData, "", "  "); err == nil {
		_ = os.WriteFile(".bap-revoked", mb, 0644)
		_ = os.WriteFile("../.bap-revoked", mb, 0644)
	}

	now := time.Now().UTC()
	s.auditStore.Ingest([]audit.Event{
		{
			Source:      "bap-controlplane",
			SessionID:   sessionTarget,
			Executable:  "bapcontrolplane",
			FullCommand: fmt.Sprintf("REVOKE_ACCESS target=%s user=%s", target, userID),
			Decision:    "deny",
			Reason:      fmt.Sprintf("Access revoked by administrator for user %s (target %s). All active sessions revoked and future sessions blocked.", userID, revokedName),
			DurationMs:  1,
			Timestamp:   now.Format(time.RFC3339),
			ExitCode:    1,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"target":      target,
		"agent_name":  revokedName,
		"user_id":     userID,
		"spiffe_id":   spiffeID,
		"session_id":  sessionTarget,
		"status":      "revoked",
		"action":      "revoke",
		"message":     fmt.Sprintf("Access revoked for %s (%s) and future sessions blocked. %s", revokedName, spiffeID, workstationKillNote),
		"kill_status": "REVOKED",
	})
}

func isLoopbackAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return ip.IsLoopback()
}

func (s *Server) logSecurityAlert(r *http.Request, category string, reason string) {
	if s.auditStore == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.auditStore.Ingest([]audit.Event{
		{
			EventID:     fmt.Sprintf("sec-alert-%s", audit.UniqueSuffix()),
			Source:      "controlplane-auth",
			Executable:  r.URL.Path,
			FullCommand: fmt.Sprintf("%s %s from %s", r.Method, r.URL.Path, r.RemoteAddr),
			Decision:    "deny",
			Reason:      reason,
			Timestamp:   now,
			ExitCode:    403,
			KeyExchange: keyExchange(r),
		},
	})
}

// Admin credentials are explicit request headers, never ambient cookies.
func adminCredential(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return r.Header.Get("X-BAP-Admin-Token")
}

// telemetryViewerCredential extracts admin credentials for read-only telemetry and SSE streams,
// allowing explicit headers, URL query parameters (for EventSource), and local dashboard cookies.
func telemetryViewerCredential(r *http.Request) string {
	if cred := adminCredential(r); cred != "" {
		return cred
	}
	// A credential in a URL lands in access logs, proxies and browser history, so no route accepts
	// one. Streams (EventSource cannot set headers) use a short-lived single-use ?ticket= instead,
	// checked in requireAdminViewer. Everything else needs the header or the dashboard cookie.
	if c, err := r.Cookie("bap_admin_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func (s *Server) isAdminCaller(r *http.Request) bool {
	if (s.allowRemoteAdmin || isLoopbackAddress(r.RemoteAddr)) && adminCredential(r) == "" && s.signedInAdmin(r) {
		return true
	}
	token := adminCredential(r)
	return s.adminToken != "" && token != "" &&
		(s.allowRemoteAdmin || isLoopbackAddress(r.RemoteAddr)) &&
		subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1
}

func (s *Server) isAdminViewer(r *http.Request) bool {
	// A viewer may only read: many handlers take this check as enough for a GET.
	if who, ok := s.signedIn(r); ok && adminCredential(r) == "" && (who.Role == roleViewer && readOnly(r) && !holdsTokens(r.URL.Path) || who.Role == roleAdmin && (readOnly(r) || s.signedInAdmin(r))) {
		return true
	}
	token := telemetryViewerCredential(r)
	return s.adminToken != "" && token != "" &&
		subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1
}

// drainSmallRequestBody consumes modest incoming POST/PUT payloads before returning an early
// rejection on Connection: close sockets so Windows loopback connections do not emit a TCP RST
// while the client is still transmitting or reading the HTTP error status line.
func drainSmallRequestBody(r *http.Request) {
	if r == nil || r.Body == nil {
		return
	}
	if r.ContentLength > 0 && r.ContentLength <= 64<<10 {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
	}
}

// requireGatewayOrAdmin protects /oauth2/introspect and /access/v1/evaluation so only the gateway
// PEP or administrator can spend a grant's use and record its request digest (Gap #6).
func (s *Server) requireGatewayOrAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gwToken := strings.TrimSpace(os.Getenv("BAP_GATEWAY_TOKEN"))
		if s.adminToken == "" && gwToken == "" {
			drainSmallRequestBody(r)
			writeError(w, http.StatusServiceUnavailable, "Gateway or administrative authentication is not configured")
			return
		}
		if s.isAdminCaller(r) {
			s.adminThrottle().reset(clientAddress(r))
			next(w, r)
			return
		}
		presented := strings.TrimSpace(r.Header.Get("X-BAP-Gateway-Token"))
		if presented == "" {
			presented = adminCredential(r)
		}
		if gwToken != "" && presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(gwToken)) == 1 {
			next(w, r)
			return
		}
		drainSmallRequestBody(r)
		if presented == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="bap-controlplane-gateway"`)
			writeError(w, http.StatusUnauthorized, "Gateway or administrative credential required")
		} else {
			s.logSecurityAlert(r, "UNAUTHORIZED_GATEWAY", "Gateway credential invalid")
			writeError(w, http.StatusForbidden, "Invalid gateway or administrative credential")
		}
	}
}

func (s *Server) requireAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" {
			drainSmallRequestBody(r)
			writeError(w, http.StatusServiceUnavailable, "Administrative authentication is not configured")
			return
		}
		if !s.allowRemoteAdmin && !isLoopbackAddress(r.RemoteAddr) {
			drainSmallRequestBody(r)
			writeError(w, http.StatusForbidden, "Remote administration is disabled")
			return
		}
		if s.isAdminCaller(r) {
			s.adminThrottle().reset(clientAddress(r))
		} else {
			drainSmallRequestBody(r)
			// Throttle repeated invalid credentials and stop each one from writing an audit
			// event once the client is over the limit; a valid credential is never throttled.
			// Only a presented-but-wrong credential is a guess; an absent one is not counted.
			if adminCredential(r) != "" {
				if over, retry := s.adminThrottle().recordFailure(clientAddress(r)); over {
					w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds())+1))
					writeError(w, http.StatusTooManyRequests, "Too many invalid administrative credentials")
					return
				}
			}
			s.logSecurityAlert(r, "UNAUTHORIZED_ADMIN", "Administrative credential missing or invalid")
			if adminCredential(r) == "" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="bap-controlplane-admin"`)
				writeError(w, http.StatusUnauthorized, "Administrative credential required")
			} else {
				writeError(w, http.StatusForbidden, "Invalid administrative credential")
			}
			return
		}
		next(w, r)
	}
}

// requireAdminViewer protects control-plane read routes. It accepts the same credential sources as
// telemetryViewerCredential (Authorization header, dashboard cookie, and the token query parameter
// on /stream routes only) and shares the invalid-credential throttle with requireAdminAuth.
func (s *Server) requireAdminViewer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" {
			writeError(w, http.StatusServiceUnavailable, "Administrative authentication is not configured")
			return
		}
		if !s.allowRemoteAdmin && !isLoopbackAddress(r.RemoteAddr) {
			writeError(w, http.StatusForbidden, "Remote administration is disabled")
			return
		}
		if s.isAdminViewer(r) {
			s.adminThrottle().reset(clientAddress(r))
			next(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/stream") {
			if t := r.URL.Query().Get("ticket"); t != "" {
				if s.consumeStreamTicket(t) {
					next(w, r)
					return
				}
				if over, retry := s.adminThrottle().recordFailure(clientAddress(r)); over {
					w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds())+1))
					writeError(w, http.StatusTooManyRequests, "Too many invalid administrative credentials")
					return
				}
				writeError(w, http.StatusForbidden, "Invalid or expired stream ticket")
				return
			}
		}
		cred := telemetryViewerCredential(r)
		if cred != "" {
			if over, retry := s.adminThrottle().recordFailure(clientAddress(r)); over {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds())+1))
				writeError(w, http.StatusTooManyRequests, "Too many invalid administrative credentials")
				return
			}
		}
		s.logSecurityAlert(r, "UNAUTHORIZED_ADMIN", "Administrative credential missing or invalid")
		if cred == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="bap-controlplane-admin"`)
			writeError(w, http.StatusUnauthorized, "Administrative credential required")
		} else {
			writeError(w, http.StatusForbidden, "Invalid administrative credential")
		}
	}
}

// Compatibility endpoint: verifies supplied credentials, never bootstraps them.
func (s *Server) handleInspectorHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	s.requireAdminAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "authorized",
			"role":        "ciso_admin",
			"permissions": []string{"kill_switch", "audit_read", "session_revoke", "fleet_scale"},
		})
	})(w, r)
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid login JSON")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeError(w, http.StatusBadRequest, "Expected one JSON object")
		return
	}
	if req.Token != "" {
		r.Header.Set("Authorization", "Bearer "+req.Token)
	}
	s.requireAdminAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "authorized",
			"role":        "ciso_admin",
			"permissions": []string{"kill_switch", "audit_read", "session_revoke", "fleet_scale"},
		})
	})(w, r)
}

func redactedTelemetry(value any) any {
	data, _ := json.Marshal(value)
	var copy any
	_ = json.Unmarshal(data, &copy)
	var redact func(any)
	redact = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			for key, item := range v {
				switch key {
				case "user_prompt", "agent_response", "prompt_hash", "user_id", "user_email", "owner_email", "session_id", "instance_id", "resource_id", "spiffe_id", "workstation_spiffe_id", "session_svid", "hostname", "prompt_summary":
					if item != "" && item != nil {
						v[key] = "[Protected: Admin Authentication Required]"
					}
				case "client_pid":
					if item != nil {
						v[key] = 0
					}
				case "revoked_sessions":
					v[key] = []any{}
				default:
					redact(item)
				}
			}
		case []any:
			for _, item := range v {
				redact(item)
			}
		}
	}
	redact(copy)
	return copy
}
func (s *Server) writeTelemetry(w http.ResponseWriter, r *http.Request, value any) {
	if !s.isAdminViewer(r) && (s.adminToken != "" || !isLoopbackAddress(r.RemoteAddr)) {
		value = redactedTelemetry(value)
	}
	writeJSON(w, http.StatusOK, value)
}

func (s *Server) consumeActiveGrant(token, resource string) (*authz.GrantClaims, error) {
	return s.consumeActiveGrantWithDetails(token, "", resource, "")
}

func (s *Server) consumeActiveGrantWithDetails(token, action, resource, sessionID string) (*authz.GrantClaims, error) {
	if _, err := s.activeGrantClaims(token); err != nil {
		return nil, err
	}
	return s.minter.ConsumeWithDetails(token, action, resource, sessionID)
}

func (s *Server) consumePresentedGrant(token string, presented authz.PresentedRequest, action, resource, sessionID, digest string, keyExchanges ...string) (*authz.GrantClaims, error) {
	claims, err := s.activeGrantClaims(token)
	if err == nil {
		var consumed *authz.GrantClaims
		consumed, err = s.minter.ConsumePresentedWithDetails(token, presented, action, resource, sessionID)
		if err == nil {
			claims = consumed
		}
	}
	evidence := claims
	if evidence == nil {
		// Revoked, expired or frozen: the refusal still records which grant was shown.
		evidence, _ = s.minter.Issued(token)
	}
	if auditErr := s.recordResourceAuthorization(evidence, action, resource, digest, err, keyExchanges...); auditErr != nil && err == nil {
		return nil, fmt.Errorf("resource authorization evidence unavailable")
	}
	return claims, err
}

func (s *Server) activeGrantClaims(token string) (*authz.GrantClaims, error) {
	claims, err := s.minter.Verify(token)
	if err != nil {
		return nil, err
	}
	if s.policyStore.GetBundle().KillSwitch {
		return nil, fmt.Errorf("fleet is frozen")
	}
	for _, agent := range s.registry.List() {
		subject := agent.AgentID
		if agent.SPIFFEID != "" {
			subject = agent.SPIFFEID
		}
		if subject == claims.Sub && agent.AppID == claims.AppID && (agent.InstanceID == "" || claims.InstanceID == "" || agent.InstanceID == claims.InstanceID) {
			if agent.RecoveryOnly {
				return nil, fmt.Errorf("reporting-only identity cannot authorize execution")
			}
			if agent.Status != types.StatusActive {
				return nil, fmt.Errorf("agent is not active")
			}
			if err := s.checkGrantRun(claims.SessionID, claims.InstanceID, claims.AppID, claims.UserEmail); err != nil {
				return nil, err
			}
			if claims.ParentSessionID != "" {
				if err := s.checkGrantRun(claims.ParentSessionID, claims.InstanceID, "", claims.UserEmail); err != nil {
					return nil, err
				}
			}
			return claims, nil
		}
	}
	// A delegated subagent is not enrolled itself. Its grant is valid for as long as the enrolled agent
	// it descends from is, on the same workstation, and the sessions it names are live.
	if claims.Depth > 0 && claims.RootAgentID != "" {
		for _, agent := range s.registry.List() {
			subject := agent.AgentID
			if agent.SPIFFEID != "" {
				subject = agent.SPIFFEID
			}
			if subject != claims.RootAgentID || (agent.InstanceID != "" && claims.InstanceID != "" && agent.InstanceID != claims.InstanceID) {
				continue
			}
			if agent.RecoveryOnly {
				return nil, fmt.Errorf("reporting-only identity cannot authorize execution")
			}
			if agent.Status != types.StatusActive {
				return nil, fmt.Errorf("the agent this grant was delegated from is not active")
			}
			if err := s.checkGrantRun(claims.SessionID, claims.InstanceID, claims.AppID, claims.UserEmail); err != nil {
				return nil, err
			}
			if claims.ParentSessionID != "" {
				if err := s.checkGrantRun(claims.ParentSessionID, claims.InstanceID, "", claims.UserEmail); err != nil {
					return nil, err
				}
			}
			return claims, nil
		}
	}
	return nil, fmt.Errorf("agent is not registered")
}

// BAP-450, BAP-451, BAP-453, BAP-455: Proposal routes dispatcher
func (s *Server) handleProposalRoutes(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/governance/proposals")
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		if r.Method == http.MethodPost {
			claims, ok := s.adminOrWorkstation(w, r)
			if !ok {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var req types.SubmitProposalRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
				return
			}
			// A workstation proposes as its own agent and user, in its own sessions.
			if claims != nil {
				if req.SessionID != "" {
					if _, usable := s.usableSession(claims, req.SessionID); !usable {
						writeError(w, http.StatusForbidden, "The session is not one this caller may use")
						return
					}
				}
				req.AgentID = workstationAgent(claims)
				req.HumanID = s.workstationUser(claims)
			}
			proposal, err := s.govStore.SubmitProposal(req)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, proposal)
			return
		} else if r.Method == http.MethodGet {
			if !admitted(s.requireAdminViewer, w, r) {
				return
			}
			proposals := s.govStore.ListProposals()
			writeJSON(w, http.StatusOK, map[string]any{"count": len(proposals), "proposals": proposals})
			return
		}
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	parts := strings.Split(path, "/")
	id := parts[0]

	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			if !admitted(s.requireAdminViewer, w, r) {
				return
			}
			p, err := s.govStore.GetProposal(id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, p)
			return
		}
		// Invariant R1: Proposals are immutable once submitted. Direct mutation is forbidden.
		if r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodPost || r.Method == http.MethodDelete {
			writeError(w, http.StatusMethodNotAllowed, "Proposals are immutable; direct modification or deletion is forbidden (Invariant R1)")
			return
		}
	} else if len(parts) == 2 {
		// Deciding a proposal is the administrator's, who vouches for the names it records.
		if r.Method == http.MethodPost && !admitted(s.requireAdminAuth, w, r) {
			return
		}
		subAction := parts[1]
		if subAction == "remediate" && r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var req types.RemediateProposalRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
				return
			}
			child, err := s.govStore.RemediateProposal(id, req)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, child)
			return
		} else if subAction == "transition" && r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var req types.TransitionStateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
				return
			}
			if err := s.govStore.TransitionState(id, req.ToState, req.Actor, req.Reason); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			p, _ := s.govStore.GetProposal(id)
			writeJSON(w, http.StatusOK, p)
			return
		} else if subAction == "approve" && r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var req types.ApproveProposalRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
				return
			}
			if err := s.govStore.ApproveProposal(id, req); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
			p, _ := s.govStore.GetProposal(id)
			writeJSON(w, http.StatusOK, p)
			return
		}
	}
	writeError(w, http.StatusNotFound, "Endpoint not found")
}

// BAP-452 & BAP-453: handleAdminAction enforces "BAP Governs BAP"
func (s *Server) handleAdminAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.AdminActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	if err := s.govStore.ExecuteAdminAction(req); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "EXECUTED", "action": req.Action, "target": req.Target})
}

// BAP-456: handleReconcileOrphans
func (s *Server) handleReconcileOrphans(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	report := s.govStore.ReconcileOrphans(5 * time.Minute)
	writeJSON(w, http.StatusOK, report)
}

// BAP-457: handleSimulateGovernance
func (s *Server) handleSimulateGovernance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.SimulationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	resp, err := s.govStore.Simulate(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// BAP-458 & BAP-459: handleGetTimeline
func (s *Server) handleGetTimeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/governance/timeline/")
	id = strings.TrimSpace(id)
	if id == "" {
		writeError(w, http.StatusBadRequest, "proposal_id is required")
		return
	}
	timeline, err := s.govStore.GetTimeline(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, timeline)
}

// BAP-1001: handleValidateCedarPolicy
func (s *Server) handleValidateCedarPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		PolicyCedar string `json:"policy_cedar"`
		SchemaJSON  string `json:"schema_json,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	result := policy.ValidateCedar(req.PolicyCedar, req.SchemaJSON)
	writeJSON(w, http.StatusOK, result)
}

// BAP-1001: handleGetCurrentCedarPolicy
func (s *Server) handleGetCurrentCedarPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	bundle := s.policyStore.GetBundle()
	writeJSON(w, http.StatusOK, bundle)
}

// BAP-1001: handleDeployCedarPolicy
func (s *Server) handleDeployCedarPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		PolicyCedar     string  `json:"policy_cedar"`
		SchemaJSON      string  `json:"schema_json,omitempty"`
		KillSwitch      bool    `json:"kill_switch"`
		Reason          string  `json:"reason"`
		ExpectedVersion *uint64 `json:"expected_version,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	val := policy.ValidateCedar(req.PolicyCedar, req.SchemaJSON)
	if !val.Valid {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "Policy validation failed",
			"errors": val.Errors,
		})
		return
	}
	var bundle policy.Bundle
	if req.ExpectedVersion != nil {
		var updated bool
		bundle, updated = s.policyStore.UpdateIfVersion(req.PolicyCedar, req.SchemaJSON, req.KillSwitch, *req.ExpectedVersion)
		if !updated {
			writeError(w, http.StatusConflict, "Policy changed since it was loaded. Reload, validate and simulate again before deploying.")
			return
		}
	} else {
		bundle = s.policyStore.Update(req.PolicyCedar, req.SchemaJSON, req.KillSwitch)
	}
	if s.govStore != nil {
		_ = s.govStore.ExecuteAdminAction(types.AdminActionRequest{
			AdminID: "system-admin",
			Role:    types.RolePolicyAdmin,
			Action:  "DEPLOY_POLICY",
			Target:  fmt.Sprintf("bundle:v%d", bundle.Version),
			Details: map[string]any{
				"digest": bundle.Digest,
				"reason": req.Reason,
			},
		})
	}
	writeJSON(w, http.StatusOK, bundle)
}

// BAP-1002: handleSimulateCedarPolicy
func (s *Server) handleSimulateCedarPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2MB
	var req struct {
		DraftPolicy            string            `json:"draft_policy"`
		Scenarios              []policy.Scenario `json:"scenarios,omitempty"`
		IncludeHistoricalAudit bool              `json:"include_historical_audit"`
		MaxHistorical          int               `json:"max_historical,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	scenarios := req.Scenarios
	if req.IncludeHistoricalAudit && s.auditStore != nil {
		limit := req.MaxHistorical
		if limit <= 0 || limit > 100 {
			limit = 50
		}
		events := s.auditStore.List(limit)
		for i, ev := range events {
			scenarios = append(scenarios, policy.Scenario{
				ID:               fmt.Sprintf("audit-%d-%s", i, ev.EventID),
				Executable:       ev.Executable,
				FullCommand:      ev.FullCommand,
				Args:             ev.Arguments,
				EscapesWorkspace: false,
			})
		}
	}

	currentBundle := s.policyStore.GetBundle()
	report, err := policy.SimulatePolicySandbox(currentBundle.PolicyCedar, req.DraftPolicy, scenarios)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// BAP-1401: handleAnalyzePrompt
func (s *Server) handleAnalyzePrompt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Prompt string `json:"prompt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	result := session.AnalyzePromptSemantics(req.Prompt)
	writeJSON(w, http.StatusOK, result)
}

// BAP-1301: handleNotarizeAuditChain
func (s *Server) handleNotarizeAuditChain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Provider string `json:"provider,omitempty"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	receipt, err := s.notaryStore.NotarizeChain(req.Provider)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, receipt)
}

// BAP-1301: handleListNotarizations
func (s *Server) handleListNotarizations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	receipts := s.notaryStore.ListReceipts()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":    len(receipts),
		"receipts": receipts,
	})
}

// BAP-1302: handleExportWORMArchive
func (s *Server) handleExportWORMArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Bucket         string `json:"bucket,omitempty"`
		Prefix         string `json:"prefix,omitempty"`
		RetentionYears int    `json:"retention_years,omitempty"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	manifest, err := s.notaryStore.ExportWORMArchive(req.Bucket, req.Prefix, req.RetentionYears)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, manifest)
}

// BAP-1302: handleListWORMArchives
func (s *Server) handleListWORMArchives(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	archives := s.notaryStore.ListWORMArchives()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":    len(archives),
		"archives": archives,
	})
}

// Discovery accepts enrolled metadata reports; it never scans the server filesystem.
func (s *Server) handleShadowITScan(w http.ResponseWriter, r *http.Request) {
	s.handleDiscoveryReport(w, r)
}
func (s *Server) handleShadowITScanTrigger(w http.ResponseWriter, r *http.Request) {
	s.handleDiscoveryTrigger(w, r)
}
func (s *Server) handleShadowITFindings(w http.ResponseWriter, r *http.Request) {
	s.handleDiscoveryFindings(w, r)
}
func (s *Server) handleShadowITReports(w http.ResponseWriter, r *http.Request) {
	s.handleDiscoveryReports(w, r)
}

// handlePEPStatus returns live metadata, protected routes, and enforcement principles of the BAP Gateway PEP.
func (s *Server) handlePEPStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	gwURL := os.Getenv("BAP_GATEWAY_URL")
	if gwURL == "" {
		gwURL = "http://127.0.0.1:8090"
	}
	resp := map[string]any{
		"service":          "bap-gateway-pep",
		"status":           "OPERATIONAL",
		"gateway_url":      gwURL,
		"enforcement_mode": "RESOURCE_SIDE_ZERO_TRUST",
		"derivation_rule":  "AUTHORITATIVE_DERIVATION_BAP_411",
		"anti_spoofing":    "ACTIVE (Header X-Agent-Action Ignored)",
		"single_use_burn":  "SYNCHRONOUS_BURN_BAP_412",
		"protected_routes": []map[string]any{
			{
				"path":    "/api/v1/financial-records",
				"methods": []string{"GET", "POST"},
				"derived_actions": map[string]string{
					"GET":  "financial.records.read",
					"POST": "financial.records.write",
				},
				"auth_requirement": "Ephemeral BAP Grant Bearer",
				"max_uses":         1,
				"burn_on_use":      true,
				"status":           "PROTECTED",
			},
			{
				"path":    "/api/v1/core-banking/*",
				"methods": []string{"GET", "POST"},
				"derived_actions": map[string]string{
					"GET":  "core_banking.read",
					"POST": "core_banking.transfer",
				},
				"auth_requirement": "Ephemeral BAP Grant Bearer + Cedar Review",
				"max_uses":         1,
				"burn_on_use":      true,
				"status":           "PROTECTED",
			},
		},
		"architecture": map[string]string{
			"caller":      "Untrusted AI Agent / MCP Tool",
			"interceptor": "BAP Zero-Trust Gateway PEP (Reverse Proxy / Envoy ext_authz)",
			"downstream":  "Protected Enterprise Microservices",
			"principle":   "Zero Standing Privilege (No ambient database credentials or standing tokens)",
		},
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePEPSimulate executes or simulates live PEP decision and anti-spoofing tests.
func (s *Server) handlePEPSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Scenario string `json:"scenario"`
		Path     string `json:"path"`
		Method   string `json:"method"`
		Header   string `json:"header"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	if req.Scenario == "" {
		req.Scenario = "rogue_no_grant"
	}

	switch req.Scenario {
	case "rogue_no_grant":
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":       "rogue_no_grant",
			"pep_decision":   "DENY",
			"http_status":    401,
			"error":          "AccessDenied",
			"message":        "Blocked by Zero-Trust Gateway PEP: Rogue agent request lacking BAP Bearer Grant.",
			"security_proof": "Protected microservice was NEVER contacted. Perimeter dropped the request immediately.",
			"derivation":     "Operation attempted: financial.records.read on /api/v1/financial-records",
			"required_auth":  "Bearer <bap_grant_token>",
			"timestamp":      time.Now().UTC(),
		})
	case "header_spoofing":
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":       "header_spoofing",
			"client_header":  "X-Agent-Action: harmless.read",
			"actual_method":  "POST",
			"actual_path":    "/api/v1/financial-records",
			"pep_derivation": "financial.records.write",
			"anti_spoofing":  "SUCCESS: Client header X-Agent-Action was discarded. True operation authoritatively derived from HTTP method/path.",
			"pep_decision":   "DENY",
			"http_status":    401,
			"security_proof": "Agent cannot bypass Cedar write restrictions by claiming its action is read-only.",
			"timestamp":      time.Now().UTC(),
		})
	case "ephemeral_burn":
		grantID := fmt.Sprintf("grant-%x", time.Now().UnixNano()%0xFFFFFFFFFFFF)
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":    "ephemeral_burn",
			"grant_id":    grantID,
			"constraints": map[string]any{"max_uses": 1, "ttl_seconds": 1800},
			"call_1_result": map[string]any{
				"status":      200,
				"decision":    "ALLOW",
				"message":     "Valid Ephemeral Grant verified. Authoritative action permitted.",
				"burn_action": "Synchronously burned in Control Plane state store.",
			},
			"call_2_replay": map[string]any{
				"status":      403,
				"decision":    "DENY",
				"error":       "Forbidden",
				"message":     "Grant already consumed / burned on first use (max_uses=1).",
				"anti_replay": "CONFIRMED: Token capture cannot be replayed by malicious actor.",
			},
			"timestamp": time.Now().UTC(),
		})
	case "unapproved_tenant":
		// BAP-530: PromptArmor multi-tenant exfiltration defense
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":              "unapproved_tenant",
			"pep_decision":          "DENY",
			"http_status":           403,
			"error":                 "TenantMismatchBlocked",
			"message":               "Blocked by Multi-Tenant Exfiltration Defense: Destination tenant identity is not approved.",
			"destination_service":   "github",
			"destination_tenant_id": "attacker-org",
			"canonical_resource":    "github://attacker-org/repos/attacker-org/exfil-repo",
			"security_rule":         "PromptArmor Defense: Same-domain multi-tenant egress to unauthorized tenants is forbidden.",
			"security_proof":        "Blocked exfiltration to unapproved GitHub organization on trusted api.github.com domain.",
			"timestamp":             time.Now().UTC(),
		})
	case "external_s3_bucket":
		// BAP-530: S3 bucket owner header mismatch
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":              "external_s3_bucket",
			"pep_decision":          "DENY",
			"http_status":           403,
			"error":                 "TenantMismatchBlocked",
			"message":               "Blocked by Multi-Tenant Exfiltration Defense: Destination tenant identity is not approved.",
			"destination_service":   "aws_s3",
			"destination_tenant_id": "999999999999",
			"canonical_resource":    "s3://attacker-bucket (account:999999999999)",
			"security_rule":         "PromptArmor Defense: Upload to unapproved AWS account bucket is forbidden.",
			"security_proof":        "External AWS S3 account blocked by Gateway PEP inspection.",
			"timestamp":             time.Now().UTC(),
		})
	case "approved_tenant":
		// BAP-530: Legitimate corporate tenant permitted
		writeJSON(w, http.StatusOK, map[string]any{
			"scenario":              "approved_tenant",
			"pep_decision":          "ALLOW",
			"http_status":           200,
			"destination_service":   "github",
			"destination_tenant_id": "corp-org",
			"canonical_resource":    "github://corp-org/repos/corp-org/internal-tool",
			"security_proof":        "Authorized egress to approved enterprise tenant.",
			"timestamp":             time.Now().UTC(),
		})
	default:
		writeError(w, http.StatusBadRequest, "Unknown simulation scenario: "+req.Scenario)
	}
}

// handleEndpointLayers returns the 5-layer defense-in-depth architecture definitions.
func (s *Server) handleEndpointLayers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	osName := r.URL.Query().Get("os")
	if osName == "" {
		osName = runtime.GOOS
	}
	layers := s.endpointMgr.GetLayersReference(osName)
	writeJSON(w, http.StatusOK, map[string]any{
		"target_os": osName,
		"layers":    layers,
		"architecture": map[string]string{
			"layer_1": "Process & Lifecycle Interception Hooks (PreToolUse, prompt classification, managed-settings.json)",
			"layer_2": "Model Context Protocol (MCP) Authority Boundary (bapmcp Cedar-gated tool execution)",
			"layer_3": "Terminal Interceptor Shims (Dynamic PATH shims trapping raw subshells)",
			"layer_4": "OS Kernel Boundary Sandbox & Local Broker (Windows Job Objects / Landlock / Seatbelt)",
			"layer_5": "Authoritative Network Gateway PEP & Perimeter Backstop (Envoy ext_authz proxy, ZSP single-use grant burning)",
			"layer_a": "Cooperative Hooks (Agent-Native: PreToolUse, managed-settings.json)",
			"layer_b": "Kernel Execution Control (OS boundaries: Restricted Tokens, Landlock, Endpoint Security)",
			"layer_c": "Network Egress Pinning (Local proxy redirection + Gateway PEP backstop)",
		},
	})
}

// handleEndpointCompliance evaluates workstation compliance across Layers A, B, and C.
func (s *Server) handleEndpointCompliance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}
	var report endpoint.EndpointReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	// A workstation reports only for its own agent.
	if claims != nil {
		report.AgentID = workstationAgent(claims)
	}
	evaluated := s.endpointMgr.EvaluateCompliance(report)
	writeJSON(w, http.StatusOK, evaluated)
}

// handleEndpointMDMProfile generates deployment configuration profiles for Intune or Jamf.
func (s *Server) handleEndpointMDMProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		platform = runtime.GOOS
	}
	profile := s.endpointMgr.GenerateMDMProfile(platform)
	writeJSON(w, http.StatusOK, profile)
}

// handleEndpointStepUpChallenge initiates an interactive biometric elevation challenge.
func (s *Server) handleEndpointStepUpChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		AgentID   string  `json:"agent_id"`
		Operation string  `json:"operation"`
		RiskScore float64 `json:"risk_score"`
		PublicKey string  `json:"public_key,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	if req.AgentID == "" || req.Operation == "" {
		writeError(w, http.StatusBadRequest, "agent_id and operation are required")
		return
	}
	// A registered key is the one that must sign. A key in the request is used only for an agent
	// that has none, and never replaces it.
	pubKey := strings.TrimSpace(req.PublicKey)
	if s.registry != nil {
		if agent, err := s.registry.Get(req.AgentID); err == nil && agent.PublicKey != "" {
			if pubKey != "" && pubKey != strings.TrimSpace(agent.PublicKey) {
				writeError(w, http.StatusBadRequest, "public_key does not match the agent's registered key")
				return
			}
			pubKey = agent.PublicKey
		}
	}
	challenge := s.endpointMgr.RequestStepUp(req.AgentID, req.Operation, req.RiskScore, pubKey)
	writeJSON(w, http.StatusOK, challenge)
}

// handleEndpointStepUpVerify validates biometric attestation and mints a single-use StepUpToken.
func (s *Server) handleEndpointStepUpVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		ChallengeID        string `json:"challenge_id"`
		Method             string `json:"method"`
		BiometricSignature string `json:"biometric_signature"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	token, err := s.endpointMgr.VerifyStepUp(req.ChallengeID, req.Method, req.BiometricSignature)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Step-Up verification failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, token)
}

// handleEndpointOfflineClassify categorizes an action as Tier 1 (safe local dev) vs Tier 2 (cloud egress).
func (s *Server) handleEndpointOfflineClassify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Operation string `json:"operation"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	if req.Operation == "" {
		writeError(w, http.StatusBadRequest, "operation is required")
		return
	}
	eval := s.endpointMgr.ClassifyCapability(req.Operation)
	writeJSON(w, http.StatusOK, eval)
}

// BAP-537: handleControlQuarantine allows administrators to inspect and manage endpoint quarantine states
func (s *Server) handleControlQuarantine(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !admitted(s.requireAdminViewer, w, r) {
			return
		}
		quarantined := make([]*types.RegisteredAgent, 0)
		if s.registry != nil {
			for _, a := range s.registry.List() {
				if a.Status == types.StatusQuarantined {
					quarantined = append(quarantined, a)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"quarantined": quarantined,
			"count":       len(quarantined),
		})
		return
	}

	if r.Method == http.MethodPost {
		if !s.isAdminCaller(r) {
			writeError(w, http.StatusUnauthorized, "Admin authentication required")
			return
		}
		var req struct {
			Target string `json:"target"`
			Action string `json:"action"` // "quarantine" or "restore"
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}

		req.Action = strings.ToLower(strings.TrimSpace(req.Action))
		if req.Action != "freeze" && req.Action != "quarantine" && req.Action != "restore" && req.Action != "unfreeze" && req.Action != "unquarantine" {
			writeError(w, http.StatusBadRequest, "Action must be freeze or unfreeze")
			return
		}
		if req.Action == "restore" || req.Action == "unfreeze" || req.Action == "unquarantine" {
			agent, err := s.registry.UnquarantineTarget(req.Target)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			s.recordRecoveryRestore("agent", agent.AgentID, true)
			s.recordRecoveryRestore("agent", agent.InstanceID, true)
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "restored",
				"target":  req.Target,
				"agent":   agent,
				"message": fmt.Sprintf("Agent %s successfully restored from quarantine.", req.Target),
			})
			return
		}

		reason := req.Reason
		if reason == "" {
			reason = "Endpoint quarantined by administrator: missing heartbeats or hook tampering"
		}
		agent, err := s.registry.QuarantineTarget(req.Target, reason)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		s.recordRecoveryRestore("agent", agent.AgentID, false)
		s.recordRecoveryRestore("agent", agent.InstanceID, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "quarantined",
			"target":  req.Target,
			"agent":   agent,
			"reason":  reason,
			"message": fmt.Sprintf("Agent %s successfully quarantined across fleet.", req.Target),
		})
		return
	}

	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

// handleBindSaaSToken creates an attested session-binding for a SaaS/OAuth token (BAP-539)
func (s *Server) handleBindSaaSToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	caller, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	var req types.BindSaaSTokenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	if strings.TrimSpace(req.SessionID) == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	if strings.TrimSpace(req.Provider) == "" {
		writeError(w, http.StatusBadRequest, "provider is required")
		return
	}

	ttl := 15 * time.Minute
	if req.TTLSeconds > int(ttl/time.Second) {
		writeError(w, http.StatusBadRequest, "ttl_seconds must be at most 900")
		return
	}
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if _, usable := s.usableSession(caller, req.SessionID); !usable {
		writeError(w, http.StatusForbidden, "The session is not one this caller may use")
		return
	}
	// A workstation does not choose whose binding this is, nor can it bind scopes outside its grant.
	if caller != nil {
		req.AgentID, req.UserEmail = caller.AgentID, caller.UserEmail
		for _, sc := range req.Scopes {
			if !workstationScopePermitted(caller.Scopes, sc) {
				writeError(w, http.StatusForbidden, fmt.Sprintf("Scope %q is not in workstation permitted scopes", sc))
				return
			}
		}
	}

	binding, err := s.saasTokenMgr.BindToken(req.Provider, req.TokenID, req.SessionID, req.AgentID, req.UserEmail, req.Scopes, ttl)
	if errors.Is(err, authz.ErrTokenExists) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.auditStore != nil {
		s.auditStore.Ingest([]audit.Event{{
			EventID:     fmt.Sprintf("evt-saas-%s", audit.UniqueSuffix()),
			AgentID:     req.AgentID,
			SessionID:   binding.BoundSessionID,
			UserEmail:   req.UserEmail,
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Source:      "saas_token_governance",
			Executable:  "saas_binding",
			FullCommand: fmt.Sprintf("saas bind provider=%s token=%s scopes=%v", binding.SaaSProvider, tokenRef(binding.TokenID), binding.Scopes),
			Decision:    "ALLOW",
			Reason:      "SaaS token bound to attested session",
		}})
	}

	writeJSON(w, http.StatusCreated, binding)
}

// handleVerifySaaSToken enforces session-bound SaaS token authorization (BAP-539)
func (s *Server) handleVerifySaaSToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Verification counts a use, so it is not open to anyone who learns a token ID.
	caller, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	var req types.VerifySaaSTokenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	if strings.TrimSpace(req.TokenID) == "" {
		writeError(w, http.StatusBadRequest, "token_id is required")
		return
	}
	if strings.TrimSpace(req.CallerSessionID) == "" {
		writeError(w, http.StatusBadRequest, "caller_session_id is required")
		return
	}

	// The administrator may check any session ID, a revoked one excepted; a workstation only its own.
	_, usable := s.usableSession(caller, req.CallerSessionID)
	if s.sessionStore.IsRevoked(req.CallerSessionID) || (caller != nil && !usable) {
		writeJSON(w, http.StatusForbidden, types.VerifySaaSTokenResponse{
			Allowed: false,
			Status:  "SessionNotUsable",
			Reason:  "The session is not one this caller may use",
		})
		return
	}

	allowed, status, err := s.saasTokenMgr.VerifyUsage(req.TokenID, req.CallerSessionID, req.RequestedScope)
	if !allowed {
		if s.auditStore != nil {
			s.auditStore.Ingest([]audit.Event{{
				EventID:     fmt.Sprintf("evt-saas-viol-%s", audit.UniqueSuffix()),
				SessionID:   req.CallerSessionID,
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				Source:      "saas_token_governance",
				Executable:  "saas_verify",
				FullCommand: fmt.Sprintf("saas verify token=%s caller_session=%s scope=%s", tokenRef(req.TokenID), req.CallerSessionID, req.RequestedScope),
				Decision:    "DENY",
				Reason:      err.Error(),
			}})
		}

		statusCode := http.StatusForbidden
		if errors.Is(err, authz.ErrTokenNotFound) {
			statusCode = http.StatusNotFound
		}
		writeJSON(w, statusCode, types.VerifySaaSTokenResponse{
			Allowed: false,
			Status:  status,
			Reason:  err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, types.VerifySaaSTokenResponse{
		Allowed: true,
		Status:  status,
	})
}

// handleListSaaSTokens returns all active SaaS token bindings
func (s *Server) handleListSaaSTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	bindings := s.saasTokenMgr.ListBindings()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tokens": bindings,
		"count":  len(bindings),
	})
}

// handleAttestIntent registers and signs an immutable task intent binding (BAP-561)
func (s *Server) handleAttestIntent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	var req types.AttestIntentRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	if strings.TrimSpace(req.TaskID) == "" {
		writeError(w, http.StatusBadRequest, "task_id is required")
		return
	}
	if strings.TrimSpace(req.SessionID) == "" {
		writeError(w, http.StatusBadRequest, "session_id is required")
		return
	}

	ttl := 30 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}

	if _, usable := s.usableSession(claims, req.SessionID); !usable {
		writeError(w, http.StatusForbidden, "The session is not one this caller may use")
		return
	}
	// A workstation does not choose who the operator is.
	if claims != nil {
		req.RootOperatorEmail = claims.UserEmail
	}

	att, err := s.intentMgr.AttestIntent(req.TaskID, req.SessionID, req.RootOperatorEmail, req.GoalDescription, req.PermittedEnvs, req.PermittedActions, ttl)
	if errors.Is(err, intent.ErrTaskAttested) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.auditStore != nil {
		s.auditStore.Ingest([]audit.Event{{
			EventID:     fmt.Sprintf("evt-intent-%s", audit.UniqueSuffix()),
			SessionID:   req.SessionID,
			UserEmail:   req.RootOperatorEmail,
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Source:      "intent_governance",
			Executable:  "intent_attest",
			FullCommand: fmt.Sprintf("intent attest task=%s goal=%s envs=%v actions=%v", req.TaskID, req.GoalDescription, req.PermittedEnvs, req.PermittedActions),
			Decision:    "ALLOW",
			Reason:      "Task intent attested and cryptographically signed",
		}})
	}

	writeJSON(w, http.StatusCreated, att)
}

// handleVerifyIntent validates an attempted tool action against the task intent (BAP-561)
func (s *Server) handleVerifyIntent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	var req types.VerifyIntentRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}

	if strings.TrimSpace(req.TaskID) == "" {
		writeError(w, http.StatusBadRequest, "task_id is required")
		return
	}

	if _, visible := s.visibleIntent(claims, req.TaskID); claims != nil && !visible {
		writeError(w, http.StatusNotFound, intent.ErrTaskNotFound.Error())
		return
	}

	allowed, status, err := s.intentMgr.VerifyActionAgainstIntent(req.TaskID, req.AttemptedAction, req.TargetEnv)
	if !allowed {
		if s.auditStore != nil {
			s.auditStore.Ingest([]audit.Event{{
				EventID:     fmt.Sprintf("evt-drift-%s", audit.UniqueSuffix()),
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				Source:      "intent_governance",
				Executable:  "intent_verify",
				FullCommand: fmt.Sprintf("intent verify task=%s action=%s env=%s", req.TaskID, req.AttemptedAction, req.TargetEnv),
				Decision:    "DENY",
				Reason:      err.Error(),
			}})
		}

		statusCode := http.StatusForbidden
		if errors.Is(err, intent.ErrTaskNotFound) {
			statusCode = http.StatusNotFound
		}
		writeJSON(w, statusCode, types.VerifyIntentResponse{
			Allowed: false,
			Status:  status,
			Reason:  err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, types.VerifyIntentResponse{
		Allowed: true,
		Status:  status,
	})
}

// handleGetIntent returns the active intent attestation for a task
func (s *Server) handleGetIntent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	taskID := strings.TrimPrefix(r.URL.Path, "/api/v1/intent/")
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "task_id path parameter is required")
		return
	}

	att, visible := s.visibleIntent(claims, taskID)
	if !visible {
		writeError(w, http.StatusNotFound, intent.ErrTaskNotFound.Error())
		return
	}

	writeJSON(w, http.StatusOK, att)
}

// BAP-565: handleEscalationRequest allows an agent to request step-up approval for out-of-scope actions
func (s *Server) handleEscalationRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.StepUpEscalationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload: "+err.Error())
		return
	}

	if req.TaskID == "" || req.Action == "" {
		writeError(w, http.StatusBadRequest, "task_id and action are required")
		return
	}

	// What the reviewer is told about the requester comes from its credential. The administrator
	// may describe any session.
	var requester hitl.Requester
	if claims != nil {
		if req.SessionID != "" {
			if sess, err := s.sessionStore.GetSummary(req.SessionID); err != nil || sess.InstanceID != claims.InstanceID {
				writeError(w, http.StatusForbidden, "Session is not registered to this workstation")
				return
			}
		}
		requester = escalationRequester(claims)
		req.AgentID = claims.AgentID
	}

	esc, err := s.escalationMgr.RequestEscalationFrom(requester, req.TaskID, req.SessionID, req.AgentID, req.Resource, req.Action, req.Reason)
	if err != nil {
		if errors.Is(err, hitl.ErrDuplicateRequestThrottled) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":   "ApprovalFatigueThrottled",
				"status":  "THROTTLED",
				"message": err.Error(),
			})
			return
		}
		if errors.Is(err, hitl.ErrMaxAttemptsExceeded) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "MaxEscalationAttemptsExceeded",
				"status":  "DENIED",
				"message": err.Error(),
			})
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.auditStore != nil {
		s.auditStore.Ingest([]audit.Event{{
			EventID:     fmt.Sprintf("evt-esc-%s", audit.UniqueSuffix()),
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Source:      "hitl_governance",
			Executable:  "escalation_request",
			FullCommand: fmt.Sprintf("ESCALATION_REQUEST task=%s action=%s risk=%s workstation=%q user=%q", esc.TaskID, esc.Action, esc.RiskRating, esc.Requester.InstanceID, esc.Requester.UserEmail),
			Decision:    "PENDING",
			Reason:      esc.Reason,
		}})
	}

	writeJSON(w, http.StatusCreated, esc)
}

// BAP-565: handleEscalationResolve resolves a pending step-up request (approving/denying)
func (s *Server) handleEscalationResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req types.StepUpResolveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload: "+err.Error())
		return
	}

	if req.EscalationID == "" || req.Decision == "" {
		writeError(w, http.StatusBadRequest, "escalation_id and decision are required")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approve" && decision != "deny" {
		writeError(w, http.StatusBadRequest, "decision must be approve or deny")
		return
	}
	if strings.TrimSpace(req.ReviewerEmail) == "" || req.TTLSeconds < 0 || req.TTLSeconds > 900 {
		writeError(w, http.StatusBadRequest, "reviewer_email is required and ttl_seconds must be between 0 and 900")
		return
	}

	ttl := time.Duration(req.TTLSeconds) * time.Second
	res, err := s.escalationMgr.ResolveEscalation(req.EscalationID, req.Decision, req.ReviewerEmail, ttl, resolvedWithAdminToken)
	if err != nil {
		if errors.Is(err, hitl.ErrEscalationNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		if errors.Is(err, hitl.ErrEscalationAlreadyResolved) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.auditStore != nil {
		s.auditStore.Ingest([]audit.Event{{
			EventID:     fmt.Sprintf("evt-esc-res-%s", audit.UniqueSuffix()),
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Source:      "hitl_governance",
			Executable:  "escalation_resolve",
			FullCommand: fmt.Sprintf("ESCALATION_RESOLVE id=%s decision=%s resolved_with=%s typed_reviewer=%s", res.EscalationID, res.Status, res.ResolvedWith, req.ReviewerEmail),
			Decision:    string(res.Status),
			Reason:      fmt.Sprintf("Escalation resolved with the administrator token; reviewer typed as %s (not verified)", req.ReviewerEmail),
		}})
	}

	writeJSON(w, http.StatusOK, res)
}

// BAP-565: handleListEscalations returns all active and resolved escalation requests
func (s *Server) handleListEscalations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	escs := s.escalationMgr.ListEscalations()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":       len(escs),
		"escalations": escs,
	})
}

// BAP-565: handleGetEscalation returns a specific escalation by ID to the administrator or the
// workstation that requested it. The response can carry a grant.
func (s *Server) handleGetEscalation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	claims, ok := s.adminOrWorkstation(w, r)
	if !ok {
		return
	}

	escID := strings.TrimPrefix(r.URL.Path, "/api/v1/escalation/")
	escID = strings.TrimSpace(escID)
	if escID == "" {
		writeError(w, http.StatusBadRequest, "escalation_id is required")
		return
	}

	esc, err := s.escalationMgr.GetEscalation(escID)
	// Another workstation's request is answered like one that does not exist.
	if err == nil && claims != nil && esc.Requester != escalationRequester(claims) {
		err = hitl.ErrEscalationNotFound
	}
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, esc)
}
