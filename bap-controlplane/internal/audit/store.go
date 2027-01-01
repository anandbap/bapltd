package audit

import (
	"bap-controlplane/pkg/types"
	"bap-layers"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultMaxInMemory caps how many audit events remain resident in RAM.
// Older committed events stay durable in SQLite (authority_audit) and are queried on demand.
const DefaultMaxInMemory = 10000

const genesisHash = "genesis-bapltd-control-plane"

type Event struct {
	DefenseObservations []types.DefenseObservation `json:"defense_observations,omitempty"`
	HashVersion         int                        `json:"hash_version,omitempty"`
	ReportingLayer      string                     `json:"reporting_layer,omitempty"`
	EvidenceGrade       string                     `json:"evidence_grade,omitempty"`       // verified | mediated | self_reported | presence (hash v4)
	TurnID              string                     `json:"turn_id,omitempty"`              // per-turn id for prompt deduplication (hash v4)
	DedupKey            string                     `json:"dedup_key,omitempty"`            // explicit arbitration key (hash v4)
	CorroboratingLayers []string                   `json:"corroborating_layers,omitempty"` // derived by the arbiter; not hashed
	InstanceID          string                     `json:"instance_id,omitempty"`
	EventID             string                     `json:"event_id"`
	AgentID             string                     `json:"agent_id,omitempty"`
	SessionID           string                     `json:"session_id,omitempty"`
	UserID              string                     `json:"user_id,omitempty"`
	UserEmail           string                     `json:"user_email,omitempty"`
	SPIFFEID            string                     `json:"spiffe_id,omitempty"`
	Timestamp           string                     `json:"timestamp"`
	Source              string                     `json:"source"`
	ClientPID           int                        `json:"client_pid,omitempty"`
	Executable          string                     `json:"executable"`
	Arguments           string                     `json:"arguments,omitempty"`
	FullCommand         string                     `json:"full_command"`
	Decision            string                     `json:"decision"`
	// PolicyDecision (allow | approval_required | deny) is what policy wanted, and Approval
	// (human | session | remembered_rule | auto_approve) is how a required approval was met. Both are
	// reported by the workstation, are covered by hash v10, and exist so a session history can show them.
	PolicyDecision string `json:"policy_decision,omitempty"`
	Approval       string `json:"approval,omitempty"`
	// ApprovalDetail names the session pattern, remembered rule or auto-approve window behind a
	// rule-based approval, and who made it. Reported by the workstation and not hashed.
	ApprovalDetail string `json:"approval_detail,omitempty"`
	// Workstation evidence (NEW-31). Reported by the workstation, not hashed, and bounded on ingest. It says
	// who ran the action, from which process and how it was reached; it is what a review needs to learn
	// what BAP missed. Self-reported, so it is evidence and not proof.
	ErrorMessage        string   `json:"error,omitempty"`
	Lineage             []string `json:"lineage,omitempty"`
	LineageTree         string   `json:"lineage_tree,omitempty"`
	RootAgentID         string   `json:"root_agent_id,omitempty"`
	RequestingSessionID string   `json:"requesting_session_id,omitempty"`
	LinkedSessionIDs    []string `json:"linked_session_ids,omitempty"`
	PolicyEvalMs        float64  `json:"policy_eval_ms,omitempty"`
	PreExecMs           float64  `json:"pre_exec_ms,omitempty"`
	ProcessTree         []string `json:"process_tree,omitempty"`
	ParentPID           int      `json:"parent_pid,omitempty"`
	ProcessPID          int      `json:"process_pid,omitempty"`
	CallerBinary        string   `json:"caller_binary,omitempty"`
	CallerHash          string   `json:"caller_hash,omitempty"`
	Reason              string   `json:"reason,omitempty"`
	UserPrompt          string   `json:"user_prompt,omitempty"`
	AgentResponse       string   `json:"agent_response,omitempty"`
	PrimaryIntent       string   `json:"primary_intent,omitempty"`
	SecondaryIntents    []string `json:"secondary_intents,omitempty"`
	IntentTags          []string `json:"intent_tags,omitempty"`
	IntentConfidence    float64  `json:"intent_confidence,omitempty"`
	IntentClassifier    string   `json:"intent_classifier,omitempty"`
	PromptHash          string   `json:"prompt_hash,omitempty"`
	PromptCaptured      bool     `json:"prompt_captured"`
	DurationMs          int64    `json:"duration_ms,omitempty"`
	ExitCode            int      `json:"exit_code"`
	DestinationTenantID string   `json:"destination_tenant_id,omitempty"`
	CanonicalResource   string   `json:"canonical_resource,omitempty"`
	CanonicalAction     string   `json:"canonical_action,omitempty"`
	GrantID             string   `json:"grant_id,omitempty"`
	NarrowingApplied    bool     `json:"narrowing_applied,omitempty"`
	NarrowingReason     string   `json:"narrowing_reason,omitempty"`
	RequestedActions    []string `json:"requested_actions,omitempty"`
	AllowedActions      []string `json:"allowed_actions,omitempty"`
	// PolicyVersion, GrantExpires and GrantMaxUses describe a grant the control plane issued (hash v9).
	PolicyVersion string `json:"policy_version,omitempty"`
	GrantExpires  string `json:"grant_expires,omitempty"`
	GrantMaxUses  int    `json:"grant_max_uses,omitempty"`
	ZSPConcept    string `json:"zsp_concept,omitempty"`
	// KeyExchange is the TLS key exchange of the connection the action arrived on, set by the
	// component that terminated it: the gateway for its events, otherwise the control plane (hash v6).
	KeyExchange string `json:"tls_key_exchange,omitempty"`
	// RealmID and EnclaveID say whose event this is (hash v7). Only Store.Stamp sets them: whatever a
	// reporter sends is dropped.
	RealmID   string `json:"realm_id,omitempty"`
	EnclaveID string `json:"enclave_id,omitempty"`
	// LayerDecision is what the policy layers decided for this action and why (hash v8). The
	// component that decided reports it.
	LayerDecision *layers.Record `json:"layer_decision,omitempty"`
	PreviousHash  string         `json:"previous_hash"`
	EventHash     string         `json:"event_hash"`
}

type Store struct {
	mu               sync.RWMutex
	lastHash         string
	basePrevHash     string
	baseIndex        int
	maxInMemory      int
	db               *sql.DB
	events           []Event
	seenIDs          map[string]struct{}
	verifiedCount    int
	verifiedHash     string
	integrityFailure error
	// Stamp sets the RealmID and EnclaveID of an event being ingested. Set it before serving.
	Stamp func(*Event)
}

// AttachDB binds the durable authority_audit SQLite database so evicted events remain
// deduplicated, queryable by session/limit, and chain-verifiable without holding all rows in RAM.
func (s *Store) AttachDB(db *sql.DB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db = db
}

// SetMaxInMemory sets the maximum number of recent events retained in RAM (<=0 disables eviction).
func (s *Store) SetMaxInMemory(limit int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxInMemory = limit
}

// TotalCount returns the total number of canonical events ingested (evicted + in-memory).
func (s *Store) TotalCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baseIndex + len(s.events)
}

// InMemoryCount returns the number of events currently resident in RAM.
func (s *Store) InMemoryCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events)
}

// TrimCommitted evicts committed prefix events from RAM when the in-memory window exceeds maxInMemory.
// It never evicts events beyond committedCount so uncommitted suffix links remain available for checkpointing.
func (s *Store) TrimCommitted(committedCount int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxInMemory <= 0 || len(s.events) <= s.maxInMemory {
		return
	}
	excess := len(s.events) - s.maxInMemory
	canEvict := committedCount - s.baseIndex
	if canEvict <= 0 {
		return
	}
	if excess > canEvict {
		excess = canEvict
	}
	s.evictLocked(excess)
}

func (s *Store) evictLocked(n int) {
	if n <= 0 || n > len(s.events) {
		return
	}
	for i := 0; i < n; i++ {
		delete(s.seenIDs, s.events[i].EventID)
	}
	s.basePrevHash = s.events[n-1].EventHash
	s.baseIndex += n
	remaining := make([]Event, len(s.events)-n)
	copy(remaining, s.events[n:])
	s.events = remaining
	if s.verifiedCount < s.baseIndex {
		s.verifiedCount = s.baseIndex
		s.verifiedHash = s.basePrevHash
	}
}

func (s *Store) isSeenLocked(eventID string) bool {
	if _, exists := s.seenIDs[eventID]; exists {
		return true
	}
	if s.db != nil && s.baseIndex > 0 {
		var one int
		if err := s.db.QueryRow(`SELECT 1 FROM authority_audit WHERE event_id = ? LIMIT 1`, eventID).Scan(&one); err == nil {
			return true
		}
	}
	return false
}

// VerifyAppend verifies the new suffix after an already verified immutable
// prefix. Only IngestAccepted can append ledger records; callers receive copies.
// Full independent history verification remains available through VerifyChain.
func (s *Store) VerifyAppend() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.integrityFailure != nil {
		return false, s.integrityFailure
	}
	expected := s.basePrevHash
	if expected == "" {
		expected = genesisHash
	}
	localStart := 0
	if s.verifiedCount > s.baseIndex {
		localStart = s.verifiedCount - s.baseIndex
		if localStart > len(s.events) || s.events[localStart-1].EventHash != s.verifiedHash {
			return false, fmt.Errorf("verified ledger frontier changed")
		}
		expected = s.verifiedHash
	}
	for _, ev := range s.events[localStart:] {
		if ev.PreviousHash != expected {
			return false, fmt.Errorf("append previous hash mismatch")
		}
		if computeEventHash(ev) != ev.EventHash {
			return false, fmt.Errorf("append hash mismatch")
		}
		expected = ev.EventHash
	}
	if expected != s.lastHash {
		return false, fmt.Errorf("ledger tail mismatch")
	}
	s.verifiedCount, s.verifiedHash = s.baseIndex+len(s.events), expected
	return true, nil
}

func computeEventHash(ev Event) string {
	h := sha256.New()
	h.Write([]byte(ev.PreviousHash))
	h.Write([]byte(ev.EventID))
	h.Write([]byte(ev.Timestamp))
	h.Write([]byte(ev.Source))
	h.Write([]byte(ev.FullCommand))
	h.Write([]byte(ev.Decision))
	h.Write([]byte(ev.PrimaryIntent))
	h.Write([]byte(ev.IntentClassifier))
	h.Write([]byte(ev.PromptHash))
	writeEventIdentity(h, ev)
	return hex.EncodeToString(h.Sum(nil))
}

func NewStore() *Store {
	limit := DefaultMaxInMemory
	if raw := strings.TrimSpace(os.Getenv("BAP_AUDIT_MEM_LIMIT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	return &Store{
		lastHash:     genesisHash,
		basePrevHash: genesisHash,
		maxInMemory:  limit,
		events:       make([]Event, 0),
		seenIDs:      make(map[string]struct{}),
	}
}

func (s *Store) Ingest(incoming []Event) (int, error) {
	accepted, err := s.IngestAccepted(incoming)
	return len(accepted), err
}

// IngestAccepted returns only new canonical events, so retries cannot inflate
// session counters or replay stale telemetry into the live session state.
func (s *Store) IngestAccepted(incoming []Event) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	accepted := make([]Event, 0, len(incoming))
	for _, ev := range incoming {
		if ev.EventID == "" {
			ev.EventID = fmt.Sprintf("ev-%d-%d", time.Now().UTC().UnixNano(), s.baseIndex+len(s.events))
		}
		if ev.Timestamp == "" {
			ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
		} else if parsed, err := time.Parse(time.RFC3339, ev.Timestamp); err == nil {
			ev.Timestamp = parsed.UTC().Format(time.RFC3339Nano)
		}

		// Hash what will be stored. JSON replaces invalid UTF-8, such as a character cut in half, and
		// an event hashed with the invalid bytes would no longer verify once it is read back.
		if raw, err := json.Marshal(ev); err == nil {
			var stored Event
			if json.Unmarshal(raw, &stored) == nil {
				ev = stored
			}
		}

		if s.isSeenLocked(ev.EventID) {
			continue // skip duplicate
		}

		ev.PreviousHash = s.lastHash
		ev.DefenseObservations = append([]types.DefenseObservation(nil), ev.DefenseObservations...)
		ev.HashVersion = 2
		if ev.ReportingLayer != "" {
			ev.HashVersion = 3
		}
		if ev.EvidenceGrade != "" || ev.TurnID != "" || ev.DedupKey != "" {
			ev.HashVersion = 4
		}
		if len(ev.DefenseObservations) > 0 {
			ev.HashVersion = 5
		}
		if ev.KeyExchange != "" {
			ev.HashVersion = 6
		}
		ev.RealmID, ev.EnclaveID = "", ""
		if s.Stamp != nil {
			s.Stamp(&ev)
		}
		if ev.RealmID != "" || ev.EnclaveID != "" {
			ev.HashVersion = 7
		}
		ev.LayerDecision = copyRecord(ev.LayerDecision)
		if ev.LayerDecision != nil {
			ev.HashVersion = 8
		}
		if ev.coveredByV9() {
			ev.HashVersion = 9
		}
		if ev.PolicyDecision != "" || ev.Approval != "" || ev.ApprovalDetail != "" {
			ev.HashVersion = 10
		}

		h := sha256.New()
		h.Write([]byte(ev.PreviousHash))
		h.Write([]byte(ev.EventID))
		h.Write([]byte(ev.Timestamp))
		h.Write([]byte(ev.Source))
		h.Write([]byte(ev.FullCommand))
		h.Write([]byte(ev.Decision))
		h.Write([]byte(ev.PrimaryIntent))
		h.Write([]byte(ev.IntentClassifier))
		h.Write([]byte(ev.PromptHash))
		writeEventIdentity(h, ev)
		ev.EventHash = hex.EncodeToString(h.Sum(nil))

		s.lastHash = ev.EventHash
		s.seenIDs[ev.EventID] = struct{}{}
		s.events = append(s.events, ev)
		acceptedCopy := ev
		acceptedCopy.DefenseObservations = append([]types.DefenseObservation(nil), ev.DefenseObservations...)
		acceptedCopy.LayerDecision = copyRecord(ev.LayerDecision)
		accepted = append(accepted, acceptedCopy)
	}

	// In non-durable (in-memory only) mode, evict oldest entries immediately to cap RAM.
	// In durable mode, TrimCommitted evicts right after SQLite commit.
	if s.db == nil && s.maxInMemory > 0 && len(s.events) > s.maxInMemory {
		s.evictLocked(len(s.events) - s.maxInMemory)
	}

	return accepted, nil
}

func (s *Store) List(limit int) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	total := s.baseIndex + len(s.events)
	if limit <= 0 || limit > total {
		limit = total
	}
	if limit <= len(s.events) {
		start := len(s.events) - limit
		result := make([]Event, limit)
		copy(result, s.events[start:])
		for i := range result {
			result[i].DefenseObservations = append([]types.DefenseObservation(nil), result[i].DefenseObservations...)
			result[i].LayerDecision = copyRecord(result[i].LayerDecision)
		}
		return result
	}

	// Caller asked for more events than currently reside in RAM; fetch the older prefix from SQLite.
	needPrefix := limit - len(s.events)
	var prefix []Event
	if s.db != nil && s.baseIndex > 0 && needPrefix > 0 {
		startSeq := s.baseIndex - needPrefix + 1
		if startSeq < 1 {
			startSeq = 1
		}
		rows, err := s.db.Query(`SELECT payload FROM authority_audit WHERE sequence >= ? AND sequence <= ? ORDER BY sequence`, startSeq, s.baseIndex)
		if err == nil {
			for rows.Next() {
				var raw []byte
				if rows.Scan(&raw) == nil {
					var ev Event
					if json.Unmarshal(raw, &ev) == nil {
						prefix = append(prefix, ev)
					}
				}
			}
			_ = rows.Close()
		}
	}
	result := make([]Event, 0, len(prefix)+len(s.events))
	result = append(result, prefix...)
	for _, ev := range s.events {
		ev.DefenseObservations = append([]types.DefenseObservation(nil), ev.DefenseObservations...)
		ev.LayerDecision = copyRecord(ev.LayerDecision)
		result = append(result, ev)
	}
	return result
}

// ListBySession returns every event recorded for a session in ingest order.
func (s *Store) ListBySession(sessionID string) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]Event, 0)
	if s.db != nil && s.baseIndex > 0 {
		rows, err := s.db.Query(`SELECT payload FROM authority_audit WHERE sequence <= ? AND (session_id = ? OR session_id = '') ORDER BY sequence`, s.baseIndex, sessionID)
		if err == nil {
			for rows.Next() {
				var raw []byte
				if rows.Scan(&raw) == nil {
					var ev Event
					if json.Unmarshal(raw, &ev) == nil && ev.SessionID == sessionID {
						result = append(result, ev)
					}
				}
			}
			_ = rows.Close()
		}
	}
	for _, ev := range s.events {
		if ev.SessionID == sessionID {
			ev.DefenseObservations = append([]types.DefenseObservation(nil), ev.DefenseObservations...)
			ev.LayerDecision = copyRecord(ev.LayerDecision)
			result = append(result, ev)
		}
	}
	return result
}

func (s *Store) VerifyChain() (valid bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if !valid {
			s.integrityFailure = err
		}
	}()

	expectedPrev := genesisHash
	index := 0
	if s.baseIndex > 0 {
		if s.db != nil {
			rows, qerr := s.db.Query(`SELECT payload FROM authority_audit WHERE sequence <= ? ORDER BY sequence`, s.baseIndex)
			if qerr != nil {
				return false, fmt.Errorf("query audit prefix: %w", qerr)
			}
			for rows.Next() {
				var raw []byte
				if serr := rows.Scan(&raw); serr != nil {
					_ = rows.Close()
					return false, serr
				}
				var ev Event
				if uerr := json.Unmarshal(raw, &ev); uerr != nil {
					_ = rows.Close()
					return false, uerr
				}
				if ev.PreviousHash != expectedPrev {
					_ = rows.Close()
					return false, fmt.Errorf("chain broken at index %d: expected previous %s, got %s", index, expectedPrev, ev.PreviousHash)
				}
				if computed := computeEventHash(ev); ev.EventHash != computed {
					_ = rows.Close()
					return false, fmt.Errorf("hash mismatch at index %d: event_hash %s != computed %s", index, ev.EventHash, computed)
				}
				expectedPrev = ev.EventHash
				index++
			}
			if rerr := rows.Err(); rerr != nil {
				_ = rows.Close()
				return false, rerr
			}
			_ = rows.Close()
		} else {
			expectedPrev = s.basePrevHash
			index = s.baseIndex
		}
	}

	for _, ev := range s.events {
		if ev.PreviousHash != expectedPrev {
			return false, fmt.Errorf("chain broken at index %d: expected previous %s, got %s", index, expectedPrev, ev.PreviousHash)
		}
		if computed := computeEventHash(ev); ev.EventHash != computed {
			return false, fmt.Errorf("hash mismatch at index %d: event_hash %s != computed %s", index, ev.EventHash, computed)
		}
		expectedPrev = ev.EventHash
		index++
	}
	return true, nil
}

// LastHash returns the current tail hash of the sequential SHA-256 chain.
func (s *Store) LastHash() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastHash
}

// Version 2 binds authenticated ownership without rewriting legacy chain links.
func writeEventIdentity(h hash.Hash, ev Event) {
	if ev.HashVersion >= 5 {
		raw, _ := json.Marshal(ev.DefenseObservations)
		h.Write([]byte("\x00bap-defense-observations-v5\x00"))
		h.Write(raw)
	}
	if ev.HashVersion < 2 {
		return
	}
	identity, _ := json.Marshal([]string{ev.SessionID, ev.InstanceID, ev.SPIFFEID, ev.UserID, ev.UserEmail})
	h.Write([]byte("\x00bap-audit-identity-v2\x00"))
	h.Write(identity)
	if ev.HashVersion >= 3 {
		layer, _ := json.Marshal(ev.ReportingLayer)
		h.Write([]byte("\x00bap-reporting-layer-v3\x00"))
		h.Write(layer)
	}
	if ev.HashVersion >= 4 {
		fallback, _ := json.Marshal([]string{ev.EvidenceGrade, ev.TurnID, ev.DedupKey})
		h.Write([]byte("\x00bap-evidence-grade-v4\x00"))
		h.Write(fallback)
	}
	if ev.HashVersion >= 6 {
		exchange, _ := json.Marshal(ev.KeyExchange)
		h.Write([]byte("\x00bap-tls-key-exchange-v6\x00"))
		h.Write(exchange)
	}
	if ev.HashVersion >= 7 {
		tenant, _ := json.Marshal([]string{ev.RealmID, ev.EnclaveID})
		h.Write([]byte("\x00bap-tenancy-v7\x00"))
		h.Write(tenant)
	}
	if ev.HashVersion >= 8 {
		decision, _ := json.Marshal(ev.LayerDecision)
		h.Write([]byte("\x00bap-layer-decision-v8\x00"))
		h.Write(decision)
	}
	if ev.HashVersion >= 9 {
		grant, _ := json.Marshal([]any{ev.Executable, ev.CanonicalAction, ev.CanonicalResource, ev.GrantID, ev.Reason,
			ev.ApprovalDetail, ev.Lineage, ev.PolicyVersion, ev.GrantExpires, ev.GrantMaxUses, ev.ExitCode})
		h.Write([]byte("\x00bap-grant-record-v9\x00"))
		h.Write(grant)
	}
	// How an action was approved (backlog B15).
	if ev.HashVersion >= 10 {
		approval, _ := json.Marshal([]string{ev.PolicyDecision, ev.Approval, ev.ApprovalDetail})
		h.Write([]byte("\x00bap-approval-v10\x00"))
		h.Write(approval)
	}
}

// GrantSource and GrantExecutable mark the control plane's own record of a grant decision.
const (
	GrantSource     = "controlplane-grants"
	GrantExecutable = "GRANT"
)

// IsGrantRecord reports whether the event is the record of a grant decision.
func (e Event) IsGrantRecord() bool {
	return e.Source == GrantSource && e.Executable == GrantExecutable
}

// AssuranceSource marks the control plane's record of a verification run.
const AssuranceSource = "controlplane-assurance"

// coveredByV9 names the events a call is built from on the control plane's or a gateway's word, and
// the verification runs the assurance page reads.
func (e Event) coveredByV9() bool {
	switch e.Source {
	case "grant_consume", "resource_authorization", "bap-gateway-pep", AssuranceSource:
		return true
	}
	return e.IsGrantRecord() || e.IsGrantRevocation()
}

// IsGrantRevocation reports whether the event is the record of a revoked grant.
func (e Event) IsGrantRevocation() bool {
	return e.Source == "controlplane-admin" && e.Executable == "grant.revoke"
}

// copyRecord keeps a caller from changing a stored, already hashed decision.
func copyRecord(r *layers.Record) *layers.Record {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}
