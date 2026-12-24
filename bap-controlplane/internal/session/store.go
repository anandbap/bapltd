package session

import (
	"bap-controlplane/internal/spiffeid"
	"bap-controlplane/internal/trustdomain"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/pgdb"
	"bap-controlplane/pkg/types"

	_ "modernc.org/sqlite"
)

// Session represents an active or historical agent execution session (e.g., a Claude Code or Copilot run).
type Session struct {
	DefenseObservations []types.DefenseObservation `json:"defense_observations,omitempty"`
	DefenseLayers       []DefenseLayer             `json:"defense_layers"`
	ReportingLayers     []string                   `json:"reporting_layers,omitempty"`
	ReportingLayer      string                     `json:"reporting_layer,omitempty"`
	HooksDisabled       bool                       `json:"hooks_disabled,omitempty"`
	Coverage            map[string]string          `json:"coverage,omitempty"`        // derived per-layer state, see coverage.go
	DegradedReason      string                     `json:"degraded_reason,omitempty"` // derived, see coverage.go
	Containment         types.Containment          `json:"containment"`               // set by the control plane only; no client request carries it
	EnforcementTier     string                     `json:"enforcement_tier,omitempty"`
	SessionID           string                     `json:"session_id"`
	AppID               string                     `json:"app_id"`
	InstanceID          string                     `json:"instance_id,omitempty"`
	ResourceID          string                     `json:"resource_id,omitempty"`
	WorkstationSPIFFEID string                     `json:"workstation_spiffe_id,omitempty"`
	SessionSVID         string                     `json:"session_svid,omitempty"`
	AgentName           string                     `json:"agent_name,omitempty"`
	UserID              string                     `json:"user_id,omitempty"`
	UserEmail           string                     `json:"user_email,omitempty"`
	SPIFFEID            string                     `json:"spiffe_id,omitempty"`
	Status              string                     `json:"status"` // "active", "closed", or "revoked"
	StartedAt           time.Time                  `json:"started_at"`
	EndedAt             *time.Time                 `json:"ended_at,omitempty"`
	LastActiveAt        time.Time                  `json:"last_active_at"`
	ClientPID           int                        `json:"client_pid,omitempty"`
	Hostname            string                     `json:"hostname,omitempty"`
	TotalEvents         int                        `json:"total_events"`
	AllowedCount        int                        `json:"allowed_count"`
	DeniedCount         int                        `json:"denied_count"`
	CloseReason         string                     `json:"close_reason,omitempty"`
	UserPrompt          string                     `json:"user_prompt,omitempty"`
	PromptRiskScore     float64                    `json:"prompt_risk_score,omitempty"`
	PromptRiskLevel     string                     `json:"prompt_risk_level,omitempty"`
	InjectionSignals    []string                   `json:"injection_signals,omitempty"`
	IsHighRisk          bool                       `json:"is_high_risk,omitempty"`
	Intent              IntentContext              `json:"intent"`
	IntentHistory       []string                   `json:"intent_history,omitempty"`
	PromptCount         int                        `json:"prompt_count,omitempty"`
	Events              []audit.Event              `json:"events,omitempty"`
	// Delegation Lineage (BAP-532)
	ParentSessionID string   `json:"parent_session_id,omitempty"`
	ParentAgentID   string   `json:"parent_agent_id,omitempty"`
	ParentGrantID   string   `json:"parent_grant_id,omitempty"`
	RootAgentID     string   `json:"root_agent_id,omitempty"`
	GrantID         string   `json:"grant_id,omitempty"`
	Lineage         []string `json:"lineage,omitempty"`
	LineageTree     string   `json:"lineage_tree,omitempty"`
	ReconciledTo    string   `json:"reconciled_to,omitempty"`
	PrincipalID     string   `json:"principal_id,omitempty"`
	PrincipalSVID   string   `json:"principal_svid,omitempty"`
}

// IntentContext is mission context produced deterministically at BAP Edge.
// It is observable evidence, not an authorization grant.
type IntentContext struct {
	Primary           string   `json:"primary"`
	Secondary         []string `json:"secondary,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	Confidence        float64  `json:"confidence"`
	ClassifierVersion string   `json:"classifier_version"`
	Source            string   `json:"source"`
	Evidence          []string `json:"evidence,omitempty"`
	PromptHash        string   `json:"prompt_hash,omitempty"`
	PromptCaptured    bool     `json:"prompt_captured"`
	PromptRiskScore   float64  `json:"prompt_risk_score,omitempty"`
	PromptRiskLevel   string   `json:"prompt_risk_level,omitempty"`
	InjectionSignals  []string `json:"injection_signals,omitempty"`
	IsHighRisk        bool     `json:"is_high_risk,omitempty"`
}

// SessionStartRequest contains fields to initiate a session.
type SessionStartRequest struct {
	ReportingLayer      string        `json:"reporting_layer,omitempty"`
	HooksDisabled       bool          `json:"hooks_disabled,omitempty"`
	EnforcementTier     string        `json:"enforcement_tier,omitempty"`
	SessionID           string        `json:"session_id,omitempty"`
	AppID               string        `json:"app_id"`
	InstanceID          string        `json:"instance_id,omitempty"`
	ResourceID          string        `json:"resource_id,omitempty"`
	WorkstationSPIFFEID string        `json:"workstation_spiffe_id,omitempty"`
	SessionSVID         string        `json:"session_svid,omitempty"`
	AgentName           string        `json:"agent_name,omitempty"`
	UserID              string        `json:"user_id,omitempty"`
	UserEmail           string        `json:"user_email,omitempty"`
	SPIFFEID            string        `json:"spiffe_id,omitempty"`
	ClientPID           int           `json:"client_pid,omitempty"`
	Hostname            string        `json:"hostname,omitempty"`
	UserPrompt          string        `json:"user_prompt,omitempty"`
	Intent              IntentContext `json:"intent,omitempty"`
	ParentSessionID     string        `json:"parent_session_id,omitempty"`
	ParentAgentID       string        `json:"parent_agent_id,omitempty"`
	ParentGrantID       string        `json:"parent_grant_id,omitempty"`
	RootAgentID         string        `json:"root_agent_id,omitempty"`
	GrantID             string        `json:"grant_id,omitempty"`
	Lineage             []string      `json:"lineage,omitempty"`
	LineageTree         string        `json:"lineage_tree,omitempty"`
	PrincipalID         string        `json:"principal_id,omitempty"`
	PrincipalSVID       string        `json:"principal_svid,omitempty"`
}

// CanonicalIntentCategories lists all recognized mission categories.
var CanonicalIntentCategories = []string{
	"BUG_FIX",
	"FEATURE_ENHANCEMENT",
	"DATABASE_CHANGE",
	"INVESTIGATION",
	"REFACTOR",
	"TEST_VERIFICATION",
	"DOCUMENTATION",
	"MIGRATION",
	"DEPLOYMENT_RELEASE",
	"WORK_MANAGEMENT",
	"SECURITY_REMEDIATION",
	"UNKNOWN",
}

func initIntentMap() map[string]int {
	m := make(map[string]int, len(CanonicalIntentCategories))
	for _, c := range CanonicalIntentCategories {
		m[c] = 0
	}
	return m
}

// PromptRecord stores a timestamped prompt submission for time-windowed analytics.
type PromptRecord struct {
	SessionID string    `json:"session_id"`
	Category  string    `json:"category"`
	Timestamp time.Time `json:"timestamp"`
}

// IntentStatsSummary contains total prompts and category counts for a timeframe.
type IntentStatsSummary struct {
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
}

// IntentWindows represents time-windowed intent captures across Live, Day, Week, and Month.
type IntentWindows struct {
	Live  IntentStatsSummary `json:"live"`
	Day   IntentStatsSummary `json:"day"`
	Week  IntentStatsSummary `json:"week"`
	Month IntentStatsSummary `json:"month"`
}

// Store manages sessions in memory with thread safety and optional SQLite durability.
type Store struct {
	mu                sync.RWMutex
	sessions          map[string]*Session
	order             []string // chronological order of session IDs
	revokedUsers      map[string]bool
	intentCounts      map[string]int
	totalPrompts      int
	prompts           []PromptRecord
	principals        map[string]*types.AgentPrincipal
	sessionPrincipals map[string]string
	zspGrants         map[string]*types.TaskGrant
	db                *sql.DB // persistent SQLite storage
	promptIndexes     map[string]*promptIndex
}

// NewStore creates an in-memory Store (for tests or backward compatibility).
func NewStore() *Store {
	return &Store{
		sessions:          make(map[string]*Session),
		order:             make([]string, 0),
		revokedUsers:      make(map[string]bool),
		intentCounts:      initIntentMap(),
		prompts:           make([]PromptRecord, 0),
		principals:        make(map[string]*types.AgentPrincipal),
		sessionPrincipals: make(map[string]string),
		zspGrants:         make(map[string]*types.TaskGrant),
	}
}

func openSQLite(dbPath string) (*sql.DB, error) {
	// Authority checkpoints include enrollment codes and security state. Create the database
	// owner-only before SQLite opens it; keep its directory on protected persistent storage.
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database at %s: %w", dbPath, err)
	}

	_, _ = db.Exec("PRAGMA journal_mode=WAL;")
	_, _ = db.Exec("PRAGMA busy_timeout=5000;")
	if _, err := db.Exec("PRAGMA synchronous=FULL;"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// NewStoreWithDB creates an initialized Store persisted in a SQLite file or a PostgreSQL URL.
func NewStoreWithDB(dbPath string) (*Store, error) {
	if dbPath == "" || dbPath == ":memory:" || dbPath == "memory" {
		return NewStore(), nil
	}
	var db *sql.DB
	if pgdb.IsURL(dbPath) {
		var err error
		if db, err = pgdb.Open(dbPath); err != nil {
			return nil, fmt.Errorf("failed to open PostgreSQL: %w", err)
		}
	} else {
		var err error
		if db, err = openSQLite(dbPath); err != nil {
			return nil, err
		}
	}

	createTableSQL := `
	CREATE TABLE IF NOT EXISTS sessions (
		session_id TEXT PRIMARY KEY,
		app_id TEXT NOT NULL,
		instance_id TEXT,
		user_id TEXT,
		user_email TEXT,
		spiffe_id TEXT,
		status TEXT NOT NULL,
		started_at TEXT NOT NULL,
		ended_at TEXT,
		last_active_at TEXT NOT NULL,
		client_pid INTEGER,
		hostname TEXT,
		total_events INTEGER DEFAULT 0,
		allowed_count INTEGER DEFAULT 0,
		denied_count INTEGER DEFAULT 0,
		close_reason TEXT
	);
	CREATE TABLE IF NOT EXISTS revoked_users (
		username TEXT PRIMARY KEY,
		revoked_at TEXT NOT NULL,
		reason TEXT
	);
	CREATE TABLE IF NOT EXISTS intent_stats (
		category TEXT PRIMARY KEY,
		count INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS prompt_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id TEXT,
		category TEXT NOT NULL,
		timestamp TEXT NOT NULL
	);`
	if _, err := db.Exec(createTableSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize sqlite sessions schema: %w", err)
	}
	// Forward-compatible migration for databases created before mission intent
	// became part of the session contract.
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN intent_json TEXT`)
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN user_prompt TEXT`)
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN agent_name TEXT`)
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN reporting_json TEXT`)
	_, _ = db.Exec(`ALTER TABLE sessions ADD COLUMN defense_json TEXT`)

	store := &Store{
		sessions:          make(map[string]*Session),
		order:             make([]string, 0),
		revokedUsers:      make(map[string]bool),
		intentCounts:      initIntentMap(),
		prompts:           make([]PromptRecord, 0),
		principals:        make(map[string]*types.AgentPrincipal),
		sessionPrincipals: make(map[string]string),
		zspGrants:         make(map[string]*types.TaskGrant),
		db:                db,
	}

	if err := store.EnsureZSPGrantsSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize sqlite zsp_grants schema: %w", err)
	}

	if err := store.loadFromDB(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to restore sessions from sqlite: %w", err)
	}

	return store, nil
}

// GenerateSessionID creates a unique session identifier.
func GenerateSessionID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	if prefix == "" {
		prefix = "sess"
	}
	return fmt.Sprintf("%s-%s-%s", prefix, time.Now().Format("150405"), hex.EncodeToString(b))
}

// CleanUserPrompt unmasks and sanitizes prompt text from CLI transcripts and hook payloads,
// stripping XML metadata wrappers (<USER_REQUEST>, <ADDITIONAL_METADATA>, etc.).
func CleanUserPrompt(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if start := strings.Index(s, "<USER_REQUEST>"); start != -1 {
		inner := s[start+len("<USER_REQUEST>"):]
		if end := strings.Index(inner, "</USER_REQUEST>"); end != -1 {
			s = inner[:end]
		} else {
			s = inner
		}
	} else {
		for _, tag := range []string{"<ADDITIONAL_METADATA>", "<USER_SETTINGS_CHANGE>", "<SYSTEM_INFO>"} {
			if idx := strings.Index(s, tag); idx != -1 {
				s = s[:idx]
			}
		}
	}
	s = strings.ReplaceAll(s, "<USER_REQUEST>", "")
	s = strings.ReplaceAll(s, "</USER_REQUEST>", "")
	return strings.TrimSpace(s)
}

func normalizeIntent(intent IntentContext, prompt ...string) IntentContext {
	cleanP := ""
	if len(prompt) > 0 {
		cleanP = CleanUserPrompt(prompt[0])
	}
	intent.Primary = strings.ToUpper(strings.TrimSpace(intent.Primary))
	if (intent.Primary == "" || intent.Primary == "UNKNOWN") && cleanP != "" {
		classified := ClassifyIntent(cleanP)
		if classified.Primary != "UNKNOWN" || intent.Primary == "" {
			intent = classified
		}
	}
	if cleanP != "" {
		analysis := AnalyzePromptSemantics(cleanP)
		intent.PromptRiskScore = analysis.RiskScore
		intent.PromptRiskLevel = analysis.RiskLevel
		intent.InjectionSignals = analysis.Signals
		intent.IsHighRisk = analysis.IsHighRisk
		if len(analysis.Evidence) > 0 {
			intent.Evidence = append(intent.Evidence, analysis.Evidence...)
		}
		if intent.PromptHash == "" {
			h := sha256.Sum256([]byte(cleanP))
			intent.PromptHash = hex.EncodeToString(h[:])
		}
	}
	if intent.Primary == "" {
		intent.Primary = "UNKNOWN"
	}
	if intent.Source == "" {
		intent.Source = "unavailable"
	}
	return intent
}

// Start creates and registers a new session or re-activates an existing one.
func (s *Store) Start(req SessionStartRequest) (*Session, error) {
	req.UserPrompt = CleanUserPrompt(req.UserPrompt)
	s.mu.Lock()
	defer s.mu.Unlock()

	sessionID := req.SessionID
	if sessionID == "" {
		prefix := "sess"
		if req.AppID != "" {
			prefix = fmt.Sprintf("sess-%s", req.AppID)
		}
		sessionID = GenerateSessionID(prefix)
	}

	now := time.Now().UTC()
	if existing, found := s.sessions[sessionID]; found {
		if existing.Status == "revoked" {
			return nil, fmt.Errorf("session is revoked; administrator restore required")
		}
		addReportingLayer(existing, req.ReportingLayer)
		if req.HooksDisabled {
			existing.HooksDisabled = true
			addReportingLayer(existing, "unmonitored")
		}
		if req.ReportingLayer != "" {
			existing.ReportingLayer = req.ReportingLayer
			if req.ReportingLayer == "unmonitored" {
				existing.HooksDisabled = true
			}
		}
		if req.EnforcementTier != "" {
			existing.EnforcementTier = req.EnforcementTier
		} else if existing.EnforcementTier == "" {
			existing.EnforcementTier = "tier_1_standard"
		}
		if req.AgentName != "" {
			existing.AgentName = req.AgentName
		}
		if req.UserPrompt != "" {
			existing.UserPrompt = req.UserPrompt
		}
		if req.Intent.Primary != "" {
			existing.Intent = normalizeIntent(req.Intent)
		}
		if existing.Status != "active" || existing.EndedAt != nil || existing.CloseReason != "" {
			existing.EndedAt = nil
			existing.CloseReason = ""
			existing.AllowedCount = 0
			existing.DeniedCount = 0
			existing.TotalEvents = 0
			existing.StartedAt = now
		}
		existing.Status = "active"
		existing.LastActiveAt = now
		if req.ClientPID > 0 {
			existing.ClientPID = req.ClientPID
		}
		if req.Hostname != "" {
			existing.Hostname = req.Hostname
		}
		if req.UserID != "" {
			existing.UserID = req.UserID
		}
		if req.UserEmail != "" {
			existing.UserEmail = req.UserEmail
		}
		if req.InstanceID != "" {
			existing.InstanceID = req.InstanceID
		}
		if req.ResourceID != "" {
			existing.ResourceID = req.ResourceID
		}
		if req.WorkstationSPIFFEID != "" {
			existing.WorkstationSPIFFEID = req.WorkstationSPIFFEID
		}
		if req.SessionSVID != "" {
			existing.SessionSVID = req.SessionSVID
		}
		if req.ParentSessionID != "" {
			existing.ParentSessionID = req.ParentSessionID
		}
		if req.ParentAgentID != "" {
			existing.ParentAgentID = req.ParentAgentID
		}
		if req.ParentGrantID != "" {
			existing.ParentGrantID = req.ParentGrantID
		}
		if req.RootAgentID != "" {
			existing.RootAgentID = req.RootAgentID
		}
		if req.GrantID != "" {
			existing.GrantID = req.GrantID
		}
		if len(req.Lineage) > 0 {
			existing.Lineage = req.Lineage
		}
		if req.LineageTree != "" {
			existing.LineageTree = req.LineageTree
		} else if len(req.Lineage) > 0 && existing.LineageTree == "" {
			existing.LineageTree = strings.Join(req.Lineage, " -> ")
		}
		if req.UserPrompt != "" || req.Intent.Primary != "" {
			existing.UserPrompt = req.UserPrompt
			existing.Intent = normalizeIntent(req.Intent, req.UserPrompt)
			existing.IntentHistory = append(existing.IntentHistory, existing.Intent.Primary)
			existing.PromptCount++
			s.recordIntentLocked(existing.SessionID, existing.Intent.Primary, now)
		}
		s.reconcileObservedSessionsLocked(existing.ClientPID, existing.Hostname, existing.InstanceID, existing.SessionID, existing)
		s.saveSessionToDB(existing)
		return existing, nil
	}

	appID := req.AppID
	if appID == "" {
		appID = "agent"
	}

	userID := req.UserID
	if userID == "" {
		userID = "NA"
	}
	userEmail := req.UserEmail
	if userEmail == "" {
		userEmail = "NA"
	}
	spiffeID := req.SPIFFEID
	if spiffeID == "" {
		spiffeID = "NA"
	}
	agentName := req.AgentName
	if agentName == "" {
		agentName = appID
	}

	normIntent := normalizeIntent(req.Intent, req.UserPrompt)
	var hist []string
	promptCount := 0
	if req.Intent.Primary != "" || req.UserPrompt != "" {
		hist = []string{normIntent.Primary}
		promptCount = 1
		s.recordIntentLocked(sessionID, normIntent.Primary, now)
	}

	lineageTree := req.LineageTree
	if lineageTree == "" && len(req.Lineage) > 0 {
		lineageTree = strings.Join(req.Lineage, " -> ")
	}

	resourceID := req.ResourceID
	if resourceID == "" {
		resourceID = req.InstanceID
	}

	sess := &Session{
		SessionID:           sessionID,
		AppID:               appID,
		InstanceID:          req.InstanceID,
		ResourceID:          resourceID,
		WorkstationSPIFFEID: req.WorkstationSPIFFEID,
		SessionSVID:         req.SessionSVID,
		AgentName:           agentName,
		UserID:              userID,
		UserEmail:           userEmail,
		SPIFFEID:            spiffeID,
		Status:              "active",
		StartedAt:           now,
		LastActiveAt:        now,
		ClientPID:           req.ClientPID,
		Hostname:            req.Hostname,
		TotalEvents:         0,
		AllowedCount:        0,
		DeniedCount:         0,
		Events:              make([]audit.Event, 0),
		UserPrompt:          req.UserPrompt,
		PromptRiskScore:     normIntent.PromptRiskScore,
		PromptRiskLevel:     normIntent.PromptRiskLevel,
		InjectionSignals:    normIntent.InjectionSignals,
		IsHighRisk:          normIntent.IsHighRisk,
		Intent:              normIntent,
		IntentHistory:       hist,
		PromptCount:         promptCount,
		ParentSessionID:     req.ParentSessionID,
		ParentAgentID:       req.ParentAgentID,
		ParentGrantID:       req.ParentGrantID,
		RootAgentID:         req.RootAgentID,
		GrantID:             req.GrantID,
		Lineage:             req.Lineage,
		LineageTree:         lineageTree,
		HooksDisabled:       req.HooksDisabled || req.ReportingLayer == "unmonitored",
		ReportingLayer:      req.ReportingLayer,
		EnforcementTier: func() string {
			if req.EnforcementTier != "" {
				return req.EnforcementTier
			}
			return "tier_1_standard"
		}(),
		PrincipalID: func() string {
			if req.PrincipalID != "" {
				return req.PrincipalID
			}
			return GeneratePrincipalID(appID)
		}(),
	}
	sess.PrincipalSVID = spiffeid.ForPrincipal(trustdomain.Domain(), sess.InstanceID, sess.PrincipalID)

	if s.principals == nil {
		s.principals = make(map[string]*types.AgentPrincipal)
	}
	if s.sessionPrincipals == nil {
		s.sessionPrincipals = make(map[string]string)
	}
	s.principals[sess.PrincipalID] = &types.AgentPrincipal{
		PrincipalID:    sess.PrincipalID,
		AgentSessionID: sessionID,
		ClientType:     appID,
		HumanOwner:     userEmail,
		WorkstationID:  req.InstanceID,
		PrincipalSVID:  sess.PrincipalSVID,
		Status:         "active",
		Permissions:    []string{"workspace:read", "workspace:write"},
		CreatedAt:      now,
		LastActiveAt:   now,
	}
	s.sessionPrincipals[sessionID] = sess.PrincipalID

	s.sessions[sessionID] = sess
	s.order = append(s.order, sessionID)
	addReportingLayer(sess, req.ReportingLayer)
	if sess.HooksDisabled {
		addReportingLayer(sess, "unmonitored")
	}
	s.reconcileObservedSessionsLocked(sess.ClientPID, sess.Hostname, sess.InstanceID, sess.SessionID, sess)
	s.saveSessionToDB(sess)
	return sess, nil
}

func (s *Store) reconcileObservedSessionsLocked(clientPID int, hostname, instanceID, managedSessionID string, targetSess *Session) {
	if clientPID <= 0 || strings.HasPrefix(managedSessionID, "observed-") {
		return
	}
	for _, obs := range s.sessions {
		if strings.HasPrefix(obs.SessionID, "observed-") && obs.ClientPID == clientPID {
			sameHost := obs.Hostname == "" || hostname == "" || strings.EqualFold(obs.Hostname, hostname)
			sameInst := obs.InstanceID == "" || instanceID == "" || strings.EqualFold(obs.InstanceID, instanceID)
			if sameHost && sameInst {
				obs.Status = "reconciled"
				obs.CloseReason = fmt.Sprintf("Reconciled with bapedge: matched PID %d -> %s", clientPID, managedSessionID)
				obs.ReconciledTo = managedSessionID
				if targetSess != nil {
					for _, l := range obs.ReportingLayers {
						addReportingLayer(targetSess, l)
					}
				}
				s.saveSessionToDB(obs)
			}
		}
	}
}

// End marks a session as closed.
func (s *Store) End(sessionID string, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, found := s.sessions[sessionID]
	if !found {
		return fmt.Errorf("session %q not found", sessionID)
	}

	if sess.Status == "revoked" {
		return fmt.Errorf("revoked session requires administrator restore")
	}

	now := time.Now().UTC()
	sess.Status = "closed"
	sess.EndedAt = &now
	sess.LastActiveAt = now
	sess.CloseReason = reason
	s.saveSessionToDB(sess)
	return nil
}

// RevokeSession explicitly revokes a session by exact ID and cascades to all descendant sessions across the fleet (BAP-532).
func (s *Store) RevokeSession(sessionID string, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	sess, found := s.sessions[sessionID]
	if !found {
		// Even if not found, create a placeholder revoked session to prevent future enrollment
		s.sessions[sessionID] = &Session{
			SessionID:    sessionID,
			AppID:        "unknown",
			Status:       "revoked",
			StartedAt:    now,
			LastActiveAt: now,
			CloseReason:  reason,
		}
		s.order = append(s.order, sessionID)
		s.saveSessionToDB(s.sessions[sessionID])
		return nil
	}

	sess.Status = "revoked"
	sess.CloseReason = reason
	sess.LastActiveAt = now
	s.saveSessionToDB(sess)

	// Cascading revocation to all descendant sessions across the fleet (BAP-532)
	for _, other := range s.sessions {
		if other.SessionID == sessionID || other.Status == "revoked" {
			continue
		}
		isDescendant := false
		if other.ParentSessionID == sessionID || other.RootAgentID == sessionID || other.ParentAgentID == sessionID {
			isDescendant = true
		}
		for _, lin := range other.Lineage {
			if lin == sessionID {
				isDescendant = true
				break
			}
		}
		if isDescendant {
			other.Status = "revoked"
			other.CloseReason = fmt.Sprintf("Cascading revocation from parent session %s: %s", sessionID, reason)
			other.LastActiveAt = now
			s.saveSessionToDB(other)
		}
	}

	return nil
}

// GetDescendants returns all descendant sessions of a target root/parent (BAP-532).
func (s *Store) GetDescendants(target string) []*Session {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var res []*Session
	for _, sess := range s.sessions {
		if sess.SessionID == target {
			continue
		}
		isDesc := false
		if sess.ParentSessionID == target || sess.ParentAgentID == target || sess.RootAgentID == target {
			isDesc = true
		}
		for _, lin := range sess.Lineage {
			if lin == target {
				isDesc = true
				break
			}
		}
		if isDesc {
			res = append(res, sess)
		}
	}
	return res
}

// ListRevoked returns a slice of all currently revoked session IDs.
func (s *Store) ListRevoked() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	revoked := make([]string, 0)
	for id, sess := range s.sessions {
		if sess.Status == "revoked" {
			revoked = append(revoked, id)
		}
	}
	return revoked
}

// IsRevoked checks if a specific session ID is currently revoked.
func (s *Store) IsRevoked(sessionID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if sess, found := s.sessions[sessionID]; found {
		return sess.Status == "revoked"
	}
	return false
}

// InstanceLivenessWindow is how recently a session must have been active to keep its instance's
// agent presence alive when a sibling session on the same instance ends. It matches the control
// sweep's default idle timeout.
const InstanceLivenessWindow = 5 * time.Minute

// HasActiveSessionsForInstance checks if any session attached to the given instanceID is currently active and alive.
func (s *Store) HasActiveSessionsForInstance(instanceID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if instanceID == "" {
		return false
	}
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if (sess.InstanceID == instanceID || sess.SessionID == instanceID) && sess.Status == "active" {
			// A prompt-driven session can be quiet for longer than the 45s dashboard "offline" cutoff
			// while still being the live one. Use the sweep's idle window so an older session ending on
			// the same instance does not deregister it; PurgeStale still reaps genuinely dead ones.
			if now.Sub(sess.LastActiveAt) <= InstanceLivenessWindow {
				return true
			}
		}
	}
	return false
}

// IsUserRevoked checks if a username is in the revoked users list.
func (s *Store) IsUserRevoked(username string) bool {
	if username == "" || username == "NA" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revokedUsers[strings.ToLower(strings.TrimSpace(username))]
}

// RevokeUser places a user identity into revoked status, persisting it and revoking any active sessions.
func (s *Store) RevokeUser(username, reason string) {
	if username == "" || username == "NA" {
		return
	}
	u := strings.ToLower(strings.TrimSpace(username))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedUsers[u] = true
	if s.db != nil {
		_, _ = s.db.Exec(`INSERT INTO revoked_users (username, revoked_at, reason) VALUES (?, ?, ?) ON CONFLICT(username) DO UPDATE SET revoked_at=excluded.revoked_at, reason=excluded.reason`, u, time.Now().UTC().Format(time.RFC3339), reason)
	}
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if strings.EqualFold(sess.UserID, username) || strings.EqualFold(sess.UserEmail, username) {
			sess.Status = "revoked"
			sess.CloseReason = reason
			sess.LastActiveAt = now
			s.saveSessionToDB(sess)
		}
	}
}

// RestoreUser restores a user identity and clears revocation on their sessions.
func (s *Store) RestoreUser(username string) {
	if username == "" || username == "NA" {
		return
	}
	u := strings.ToLower(strings.TrimSpace(username))
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.revokedUsers, u)
	if s.db != nil {
		_, _ = s.db.Exec(`DELETE FROM revoked_users WHERE username = ?`, u)
	}
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if strings.EqualFold(sess.UserID, username) || strings.EqualFold(sess.UserEmail, username) {
			if sess.Status == "revoked" {
				sess.Status = "closed"
				sess.CloseReason = "Restored by administrator"
				sess.LastActiveAt = now
				s.saveSessionToDB(sess)
			}
		}
	}
}

// ListRevokedUsers returns a slice of all currently revoked usernames.
func (s *Store) ListRevokedUsers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]string, 0, len(s.revokedUsers))
	for u := range s.revokedUsers {
		users = append(users, u)
	}
	return users
}

// RevokeTarget finds an active session matching target (by session_id, instance_id, user_id, or user_email) and marks it revoked.
func (s *Store) RevokeTarget(target string, reason string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if sess.SessionID == target {
			sess.Status = "revoked"
			sess.CloseReason = reason
			sess.LastActiveAt = now
			s.saveSessionToDB(sess)
			return sess, nil
		}
	}
	return nil, fmt.Errorf("no session found matching %q", target)
}

// RestoreTarget restores a previously revoked session back to active (or closed if process already terminated).
func (s *Store) RestoreTarget(target string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if sess.SessionID == target {
			sess.Status = "active"
			sess.CloseReason = ""
			sess.LastActiveAt = now
			s.saveSessionToDB(sess)
			return sess, nil
		}
	}
	return nil, fmt.Errorf("no session found matching %q", target)
}

// RecordEvent associates an audit event with a session and updates counts.
func (s *Store) RecordEvent(sessionID string, ev audit.Event) {
	if sessionID == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	receivedAt := time.Now().UTC()
	eventTime, err := time.Parse(time.RFC3339Nano, ev.Timestamp)
	if err != nil || eventTime.After(receivedAt) {
		eventTime = receivedAt
	}

	sess, found := s.sessions[sessionID]
	if !found {
		// Auto-instantiate session if it does not yet exist
		now := eventTime
		appID := ev.Source
		if appID == "" {
			appID = "agent"
		}
		sess = &Session{
			SessionID:    sessionID,
			InstanceID:   ev.InstanceID,
			AppID:        appID,
			UserID:       ev.UserID,
			UserEmail:    ev.UserEmail,
			SPIFFEID:     ev.SPIFFEID,
			Status:       "active",
			StartedAt:    now,
			LastActiveAt: now,
			ClientPID:    ev.ClientPID,
			TotalEvents:  0,
			AllowedCount: 0,
			DeniedCount:  0,
			Events:       make([]audit.Event, 0),
		}
		s.sessions[sessionID] = sess
		s.order = append(s.order, sessionID)
	}

	// Re-activate session on new activity only if it was closed due to idle timeout; NEVER if revoked!
	if sess.Status == "closed" && sess.CloseReason == "idle_timeout" && eventTime.After(sess.LastActiveAt) && receivedAt.Sub(eventTime) <= 45*time.Second {
		sess.Status = "active"
		sess.EndedAt = nil
		sess.CloseReason = ""
	}

	if ev.UserID != "" && sess.UserID == "" {
		sess.UserID = ev.UserID
	}
	if ev.UserEmail != "" && sess.UserEmail == "" {
		sess.UserEmail = ev.UserEmail
	}
	if ev.SPIFFEID != "" && sess.SPIFFEID == "" {
		sess.SPIFFEID = ev.SPIFFEID
	}
	if ev.UserPrompt != "" {
		intent := IntentContext{Primary: ev.PrimaryIntent, Source: ev.Source, ClassifierVersion: ev.IntentClassifier, PromptHash: ev.PromptHash, PromptCaptured: true}
		s.observePromptLocked(sess, ev.UserPrompt, intent, ev.TurnID, ev.ReportingLayer)
	} else if ev.Executable == "user_prompt" && ev.PromptHash != "" {
		s.observePromptLocked(sess, "", IntentContext{Primary: ev.PrimaryIntent, PromptHash: ev.PromptHash, Source: ev.Source}, ev.TurnID, ev.ReportingLayer)
	}

	if eventTime.After(sess.LastActiveAt) {
		sess.LastActiveAt = eventTime
	}
	addReportingLayer(sess, ev.ReportingLayer)
	recordDefense(sess, ev)
	if ev.Decision != "observed" {
		sess.TotalEvents++
	}
	dLower := strings.ToLower(ev.Decision)
	if strings.Contains(dLower, "allow") || strings.Contains(dLower, "approve") {
		sess.AllowedCount++
	} else if strings.Contains(dLower, "deny") || strings.Contains(dLower, "block") {
		sess.DeniedCount++
	}
	sess.Events = append(sess.Events, ev)
	s.saveSessionToDB(sess)
}

// List returns the latest N sessions in reverse chronological order.
func (s *Store) List(limit int) []*Session {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	total := len(s.order)
	if limit <= 0 || limit > total {
		limit = total
	}

	result := make([]*Session, 0, limit)
	for i := total - 1; i >= 0 && len(result) < limit; i-- {
		id := s.order[i]
		if sess, found := s.sessions[id]; found {
			// Return shallow copy without embedding all raw events to keep payloads light
			cp := *sess
			cp.Events = nil // summary only
			if cp.Status == "active" && now.Sub(cp.LastActiveAt) > 45*time.Second {
				cp.Status = "offline"
			}
			applyCoverage(&cp)
			result = append(result, &cp)
		}
	}
	return result
}

// ListVisible returns sessions in reverse chronological order, pruning non-revoked sessions older than maxAge.
// Revoked sessions and sessions belonging to revoked users are NEVER pruned so administrators can inspect and restore them.
func (s *Store) ListVisible(limit int, maxAge time.Duration) []*Session {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	total := len(s.order)
	if limit <= 0 {
		limit = total
	}

	result := make([]*Session, 0, limit)
	for i := total - 1; i >= 0 && len(result) < limit; i-- {
		id := s.order[i]
		if sess, found := s.sessions[id]; found {
			isRevoked := sess.Status == "revoked" || s.revokedUsers[strings.ToLower(sess.UserID)] || s.revokedUsers[strings.ToLower(sess.UserEmail)]
			if !isRevoked && maxAge > 0 && now.Sub(sess.LastActiveAt) > maxAge {
				continue
			}
			cp := *sess
			cp.Events = nil
			if cp.Status == "active" && now.Sub(cp.LastActiveAt) > 45*time.Second {
				cp.Status = "offline"
			}
			applyCoverage(&cp)
			result = append(result, &cp)
		}
	}
	return result
}

// Get returns full session details including all linked events.
func (s *Store) Get(sessionID string) (*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, found := s.sessions[sessionID]
	if !found {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	cp := *sess
	eventsCopy := make([]audit.Event, len(sess.Events))
	copy(eventsCopy, sess.Events)
	cp.Events = Arbitrate(eventsCopy)
	if cp.Status == "active" && time.Since(cp.LastActiveAt) > 45*time.Second {
		cp.Status = "offline"
	}
	applyCoverage(&cp)
	return &cp, nil
}

// Heartbeat updates the LastActiveAt timestamp for a session, and resurrects it if prematurely timed out.
func (s *Store) Heartbeat(sessionID string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, exists := s.sessions[sessionID]
	if !exists {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}

	now := time.Now().UTC()
	sess.LastActiveAt = now
	// If prematurely closed by idle timeout while process is still actively pinging, resurrect to active
	if sess.Status == "closed" && sess.CloseReason == "idle_timeout" {
		sess.Status = "active"
		sess.EndedAt = nil
		sess.CloseReason = ""
	}
	s.saveSessionToDB(sess)
	cp := *sess
	return &cp, nil
}

// SetPromptAndIntent updates the optional raw prompt and mandatory normalized
// mission intent for a session, and increments cumulative category counts.
func (s *Store) SetPromptAndIntent(sessionID, prompt string, intent IntentContext) (*Session, error) {
	sess, _, err := s.ObservePrompt(sessionID, prompt, intent, "", "sdk")
	return sess, err
}

// ObservePrompt arbitrates all producers under the session lock. The bool reports
// a new logical turn, not another layer corroborating an existing turn.
func (s *Store) ObservePrompt(sessionID, prompt string, intent IntentContext, turnID, layer string) (*Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, exists := s.sessions[sessionID]
	if !exists {
		return nil, false, fmt.Errorf("session %q not found", sessionID)
	}
	isNew := s.observePromptLocked(sess, prompt, intent, turnID, layer)
	sess.LastActiveAt = time.Now().UTC()
	if sess.Status == "closed" && sess.CloseReason == "idle_timeout" {
		sess.Status = "active"
		sess.EndedAt = nil
		sess.CloseReason = ""
	}
	s.saveSessionToDB(sess)
	cp := *sess
	return &cp, isNew, nil
}

func (s *Store) recordIntentLocked(sessionID, category string, ts time.Time) {
	cat := strings.ToUpper(strings.TrimSpace(category))
	if cat == "" {
		cat = "UNKNOWN"
	}
	if s.intentCounts == nil {
		s.intentCounts = initIntentMap()
	}
	s.intentCounts[cat]++
	s.totalPrompts++

	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	rec := PromptRecord{
		SessionID: sessionID,
		Category:  cat,
		Timestamp: ts,
	}
	s.prompts = append(s.prompts, rec)

	if s.db != nil {
		_, _ = s.db.Exec(`
		INSERT INTO intent_stats (category, count) VALUES (?, 1)
		ON CONFLICT(category) DO UPDATE SET count = intent_stats.count + 1`, cat)
		_, _ = s.db.Exec(`
		INSERT INTO prompt_history (session_id, category, timestamp) VALUES (?, ?, ?)`,
			sessionID, cat, ts.Format(time.RFC3339Nano))
	}
}

// RecordIntent records an observed intent submission.
func (s *Store) RecordIntent(category string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordIntentLocked("", category, time.Now().UTC())
}

// GetIntentStats returns a snapshot of cumulative prompt missions by category and total count.
func (s *Store) GetIntentStats() (map[string]int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := initIntentMap()
	for k, v := range s.intentCounts {
		cp[k] = v
	}
	return cp, s.totalPrompts
}

// GetIntentWindows returns time-windowed intent captures across Live, Day, Week, and Month.
func (s *Store) GetIntentWindows() IntentWindows {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	liveMap := initIntentMap()
	dayMap := initIntentMap()
	weekMap := initIntentMap()
	monthMap := initIntentMap()
	var liveTotal, dayTotal, weekTotal, monthTotal int

	for _, rec := range s.prompts {
		diff := now.Sub(rec.Timestamp)
		if diff < 0 {
			diff = 0
		}
		// Live window: last 1 hour
		if diff <= time.Hour {
			liveMap[rec.Category]++
			liveTotal++
		}
		// Day window: last 24 hours
		if diff <= 24*time.Hour {
			dayMap[rec.Category]++
			dayTotal++
		}
		// Week window: last 7 days
		if diff <= 7*24*time.Hour {
			weekMap[rec.Category]++
			weekTotal++
		}
		// Month window: last 30 days
		if diff <= 30*24*time.Hour {
			monthMap[rec.Category]++
			monthTotal++
		}
	}

	// Fallback if prompts has fewer events than totalPrompts (e.g. from legacy DB)
	if monthTotal == 0 && s.totalPrompts > 0 {
		monthMap = s.intentCounts
		monthTotal = s.totalPrompts
		weekMap = s.intentCounts
		weekTotal = s.totalPrompts
		dayMap = s.intentCounts
		dayTotal = s.totalPrompts
		liveMap = s.intentCounts
		liveTotal = s.totalPrompts
	}

	return IntentWindows{
		Live:  IntentStatsSummary{Total: liveTotal, Counts: liveMap},
		Day:   IntentStatsSummary{Total: dayTotal, Counts: dayMap},
		Week:  IntentStatsSummary{Total: weekTotal, Counts: weekMap},
		Month: IntentStatsSummary{Total: monthTotal, Counts: monthMap},
	}
}

// ResetIntentStats zeroes out intent counts and removes persisted records.
func (s *Store) ResetIntentStats() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.intentCounts = initIntentMap()
	s.totalPrompts = 0
	s.prompts = make([]PromptRecord, 0)

	if s.db != nil {
		_, _ = s.db.Exec(`DELETE FROM intent_stats`)
		_, _ = s.db.Exec(`DELETE FROM prompt_history`)
	}
}

// SetPrompt remains for compatibility with callers that do not yet provide
// intent. It classifies the prompt using canonical rules.
func (s *Store) SetPrompt(sessionID, prompt string) (*Session, error) {
	return s.SetPromptAndIntent(sessionID, prompt, ClassifyIntent(prompt))
}

// PurgeStale marks any active sessions that have been idle for longer than maxIdle as closed.
func (s *Store) PurgeStale(maxIdle time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	closed := 0
	for _, sess := range s.sessions {
		if sess.Status == "active" && now.Sub(sess.LastActiveAt) > maxIdle {
			sess.Status = "closed"
			sess.EndedAt = &now
			sess.CloseReason = "idle_timeout"
			s.saveSessionToDB(sess)
			closed++
		}
	}
	return closed
}

// Reset marks all active sessions as closed.
func (s *Store) Reset() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	closed := 0
	for _, sess := range s.sessions {
		if sess.Status == "active" {
			sess.Status = "closed"
			sess.EndedAt = &now
			sess.CloseReason = "system_reset"
			s.saveSessionToDB(sess)
			closed++
		}
	}
	return closed
}

func (s *Store) loadFromDB() error {
	if s.db == nil {
		return nil
	}
	rows, err := s.db.Query(`SELECT session_id, app_id, instance_id, user_id, user_email, spiffe_id, status, started_at, ended_at, last_active_at, client_pid, hostname, total_events, allowed_count, denied_count, close_reason, intent_json, user_prompt, agent_name, reporting_json, defense_json FROM sessions ORDER BY started_at ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			sessID, appID, instID, uID, uEmail, spiffeID, status, startedAtStr, endedAtStr, lastActiveStr, hostname, closeReason, intentJSON, userPrompt, agentName, reportingJSON, defenseJSON sql.NullString
			clientPID, totalEv, allowCnt, denyCnt                                                                                                                                               sql.NullInt64
		)
		if err := rows.Scan(&sessID, &appID, &instID, &uID, &uEmail, &spiffeID, &status, &startedAtStr, &endedAtStr, &lastActiveStr, &clientPID, &hostname, &totalEv, &allowCnt, &denyCnt, &closeReason, &intentJSON, &userPrompt, &agentName, &reportingJSON, &defenseJSON); err != nil {
			continue
		}
		startedAt, _ := time.Parse(time.RFC3339, startedAtStr.String)
		lastActiveAt, _ := time.Parse(time.RFC3339, lastActiveStr.String)
		var endedAt *time.Time
		if endedAtStr.Valid && endedAtStr.String != "" {
			if t, err := time.Parse(time.RFC3339, endedAtStr.String); err == nil {
				endedAt = &t
			}
		}

		intent := IntentContext{}
		if intentJSON.Valid && intentJSON.String != "" {
			_ = json.Unmarshal([]byte(intentJSON.String), &intent)
		}
		sess := &Session{
			SessionID:    sessID.String,
			AppID:        appID.String,
			InstanceID:   instID.String,
			UserID:       uID.String,
			UserEmail:    uEmail.String,
			SPIFFEID:     spiffeID.String,
			Status:       status.String,
			StartedAt:    startedAt,
			EndedAt:      endedAt,
			LastActiveAt: lastActiveAt,
			ClientPID:    int(clientPID.Int64),
			Hostname:     hostname.String,
			TotalEvents:  int(totalEv.Int64),
			AllowedCount: int(allowCnt.Int64),
			DeniedCount:  int(denyCnt.Int64),
			CloseReason:  closeReason.String,
			Intent:       normalizeIntent(intent),
			UserPrompt:   CleanUserPrompt(userPrompt.String),
			AgentName:    agentName.String,
			Events:       make([]audit.Event, 0),
		}
		var layers []string
		_ = json.Unmarshal([]byte(reportingJSON.String), &layers)
		_ = json.Unmarshal([]byte(defenseJSON.String), &sess.DefenseObservations)
		for _, layer := range layers {
			addReportingLayer(sess, layer)
			if layer == "unmonitored" {
				sess.HooksDisabled = true
				sess.ReportingLayer = "unmonitored"
			}
		}

		// Architectural fix: reap stale active sessions from crashed/prior runs upon startup
		now := time.Now().UTC()
		if sess.Status == "active" && (sess.LastActiveAt.IsZero() || now.Sub(sess.LastActiveAt) > 90*time.Second) {
			sess.Status = "closed"
			sess.CloseReason = "stale_prior_shutdown"
			if sess.EndedAt == nil {
				endedAtVal := sess.LastActiveAt
				if endedAtVal.IsZero() {
					endedAtVal = now
				}
				sess.EndedAt = &endedAtVal
			}
			s.saveSessionToDB(sess)
		}

		s.sessions[sess.SessionID] = sess
		s.order = append(s.order, sess.SessionID)
	}

	uRows, err := s.db.Query(`SELECT username FROM revoked_users`)
	if err == nil {
		defer uRows.Close()
		for uRows.Next() {
			var u string
			if uRows.Scan(&u) == nil && u != "" {
				s.revokedUsers[strings.ToLower(u)] = true
			}
		}
	}

	statRows, err := s.db.Query(`SELECT category, count FROM intent_stats`)
	if err == nil {
		defer statRows.Close()
		for statRows.Next() {
			var cat string
			var cnt int
			if statRows.Scan(&cat, &cnt) == nil {
				cat = strings.ToUpper(strings.TrimSpace(cat))
				s.intentCounts[cat] = cnt
				s.totalPrompts += cnt
			}
		}
	}

	pRows, err := s.db.Query(`SELECT session_id, category, timestamp FROM prompt_history ORDER BY timestamp ASC`)
	if err == nil {
		defer pRows.Close()
		for pRows.Next() {
			var sessID, cat, tsStr string
			if pRows.Scan(&sessID, &cat, &tsStr) == nil {
				ts, _ := time.Parse(time.RFC3339Nano, tsStr)
				if ts.IsZero() {
					ts, _ = time.Parse(time.RFC3339, tsStr)
				}
				s.prompts = append(s.prompts, PromptRecord{
					SessionID: sessID,
					Category:  strings.ToUpper(strings.TrimSpace(cat)),
					Timestamp: ts,
				})
				if sess := s.sessions[sessID]; sess != nil {
					sess.PromptCount++
					sess.IntentHistory = append(sess.IntentHistory, strings.ToUpper(strings.TrimSpace(cat)))
				}
			}
		}
	}

	if s.totalPrompts == 0 {
		for _, sess := range s.sessions {
			if sess.Intent.Primary != "" && sess.Intent.Primary != "UNKNOWN" {
				s.intentCounts[sess.Intent.Primary]++
				s.totalPrompts++
			}
		}
	}

	return nil
}

func (s *Store) saveSessionToDB(sess *Session) {
	if s.db == nil || sess == nil {
		return
	}
	endedAtStr := ""
	if sess.EndedAt != nil {
		endedAtStr = sess.EndedAt.UTC().Format(time.RFC3339)
	}
	intentJSON, _ := json.Marshal(normalizeIntent(sess.Intent))
	reportingJSON, _ := json.Marshal(sess.ReportingLayers)
	defenseJSON, _ := json.Marshal(sess.DefenseObservations)
	query := `
	INSERT INTO sessions (session_id, app_id, instance_id, user_id, user_email, spiffe_id, status, started_at, ended_at, last_active_at, client_pid, hostname, total_events, allowed_count, denied_count, close_reason, intent_json, user_prompt, agent_name, reporting_json, defense_json)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(session_id) DO UPDATE SET
		status = excluded.status,
		ended_at = excluded.ended_at,
		last_active_at = excluded.last_active_at,
		total_events = excluded.total_events,
		allowed_count = excluded.allowed_count,
		denied_count = excluded.denied_count,
		close_reason = excluded.close_reason,
		intent_json = excluded.intent_json,
		user_prompt = excluded.user_prompt,
		agent_name = excluded.agent_name,
		reporting_json = excluded.reporting_json,
		defense_json = excluded.defense_json;`
	_, _ = s.db.Exec(query,
		sess.SessionID,
		sess.AppID,
		sess.InstanceID,
		sess.UserID,
		sess.UserEmail,
		sess.SPIFFEID,
		sess.Status,
		sess.StartedAt.UTC().Format(time.RFC3339),
		endedAtStr,
		sess.LastActiveAt.UTC().Format(time.RFC3339),
		sess.ClientPID,
		sess.Hostname,
		sess.TotalEvents,
		sess.AllowedCount,
		sess.DeniedCount,
		sess.CloseReason,
		string(intentJSON),
		sess.UserPrompt,
		sess.AgentName,
		string(reportingJSON),
		string(defenseJSON),
	)
}

// Close gracefully closes the SQLite database connection.
func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
