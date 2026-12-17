package audit

import (
	"bap-edge/internal/httptransport"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// AuditEntry represents a structured, tamper-evident log record for an execution request.
type AuditEntry struct {
	DefenseObservations []types.DefenseObservation `json:"defense_observations,omitempty"`
	EventID             string                     `json:"event_id,omitempty"`
	ReportingLayer      string                     `json:"reporting_layer,omitempty"`
	EvidenceGrade       string                     `json:"evidence_grade,omitempty"` // set by fallback reporters, e.g. self_reported
	TurnID              string                     `json:"turn_id,omitempty"`        // per-turn id so the control plane can dedupe prompts
	SessionID           string                     `json:"session_id,omitempty"`
	UserPrompt          string                     `json:"user_prompt,omitempty"`
	PromptHash          string                     `json:"prompt_hash,omitempty"`
	UserID              string                     `json:"user_id,omitempty"`
	UserEmail           string                     `json:"user_email,omitempty"`
	SPIFFEID            string                     `json:"spiffe_id,omitempty"`
	Timestamp           time.Time                  `json:"timestamp"`
	Source              string                     `json:"source"`
	ClientPID           int                        `json:"client_pid"`
	Executable          string                     `json:"executable"`
	Arguments           string                     `json:"arguments,omitempty"`
	FullCommand         string                     `json:"full_command"`
	ToolInput           json.RawMessage            `json:"tool_input,omitempty"`
	Decision            string                     `json:"decision"` // what happened: "allow", "deny", "pending_approval", "shadow_deny", ...
	// PolicyDecision is what policy wanted, whatever the enforcement mode then did about it:
	// "allow", "approval_required" or "deny". The same request gets the same value in enforce and audit.
	PolicyDecision      string                     `json:"policy_decision,omitempty"`
	// Approval is how a required approval was met: "human", "session", "remembered_rule" or "auto_approve".
	// GrantID names the permit. Empty when nothing needed approving or nobody approved.
	Approval            string                     `json:"approval,omitempty"`
	// ApprovalDetail says through which rule or window the approval was met and who made it, for
	// example `session-pattern rule=session-ab12 scope="go test in bap-edge" approved_by=anand ...`.
	// Not part of the entry hash (older entries and the control plane's chain check must keep
	// verifying); the hashed GrantID still ties the row to its grant.
	ApprovalDetail      string                     `json:"approval_detail,omitempty"`
	Reason              string                     `json:"reason,omitempty"`
	DurationMs          int64                      `json:"duration_ms"`
	ExitCode            int                        `json:"exit_code"`
	Error               string                     `json:"error,omitempty"`
	CanonicalAction     string                     `json:"canonical_action,omitempty"`
	CanonicalResource   string                     `json:"canonical_resource,omitempty"`
	ContentHash         string                     `json:"content_hash,omitempty"`
	// Delegation Lineage & Attenuation (BAP-532)
	Lineage             []string `json:"lineage,omitempty"`
	LineageTree         string   `json:"lineage_tree,omitempty"`
	RootAgentID         string   `json:"root_agent_id,omitempty"`
	ParentGrantID       string   `json:"parent_grant_id,omitempty"`
	GrantID             string   `json:"grant_id,omitempty"`
	RequestingSessionID string   `json:"requesting_session_id,omitempty"`
	LinkedSessionIDs    []string `json:"linked_session_ids,omitempty"`
	// ZSP Scope Attenuation & Concept Telemetry
	NarrowingApplied bool     `json:"narrowing_applied,omitempty"`
	NarrowingReason  string   `json:"narrowing_reason,omitempty"`
	RequestedActions []string `json:"requested_actions,omitempty"`
	AllowedActions   []string `json:"allowed_actions,omitempty"`
	ZSPConcept       string   `json:"zsp_concept,omitempty"`
	// Latency breakdown. DurationMs is the whole brokered command; these separate the
	// policy decision from sandbox setup. Not part of the entry hash, so older
	// entries and existing chains still verify.
	PolicyEvalMs float64 `json:"policy_eval_ms,omitempty"`
	PreExecMs    float64 `json:"pre_exec_ms,omitempty"`

	// Identity-Aware Egress Control (BAP-530)
	DestinationTenantID string `json:"destination_tenant_id,omitempty"`
	// Process-Level Supervision & Child Ancestry Tracking (BAP-534)
	ProcessTree []string `json:"process_tree,omitempty"`
	ParentPID   int      `json:"parent_pid,omitempty"`
	ProcessPID  int      `json:"process_pid,omitempty"`
	// Caller Lineage & Workload Attestation
	CallerBinary string `json:"caller_binary,omitempty"`
	CallerHash   string `json:"caller_hash,omitempty"`
	PreviousHash string `json:"previous_hash,omitempty"`
	EntryHash    string `json:"entry_hash,omitempty"`
}

var mu sync.Mutex

// SyncLog is used before deleting an independent producer's source record.
func SyncLog(path string) error {
	mu.Lock()
	defer mu.Unlock()
	if path == "" {
		path = DefaultLogPath()
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// DefaultLogPath returns the default audit log file location in .bapstate/audit.jsonl.
// Precedence: BAP_AUDIT_LOG -> LTD_AUDIT_LOG -> <.bapstate>/audit.jsonl
func DefaultLogPath() string {
	return state.AuditLogPath()
}

// ComputeEntryHash calculates a deterministic SHA-256 integrity hash for an entry.
func ComputeEntryHash(entry AuditEntry, prevHash string) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte(entry.EventID))
	h.Write([]byte(entry.SessionID))
	h.Write([]byte(entry.Timestamp.UTC().Format(time.RFC3339Nano)))
	h.Write([]byte(entry.Source))
	h.Write([]byte(strconv.Itoa(entry.ClientPID)))
	h.Write([]byte(entry.Executable))
	h.Write([]byte(entry.FullCommand))
	if len(entry.ToolInput) > 0 && string(entry.ToolInput) != "null" {
		h.Write([]byte("\x00bap-tool-input\x00"))
		// Canonicalize JSON so marshaling indentation cannot change the digest.
		var input any
		if json.Unmarshal(entry.ToolInput, &input) == nil {
			canonical, _ := json.Marshal(input)
			h.Write(canonical)
		}
	}
	h.Write([]byte(entry.Decision))
	h.Write([]byte(strconv.Itoa(entry.ExitCode)))
	if entry.ReportingLayer != "" {
		h.Write([]byte("\x00bap-reporting-layer\x00" + entry.ReportingLayer))
	}
	if entry.ContentHash != "" {
		h.Write([]byte(entry.ContentHash))
	}
	if entry.LineageTree != "" {
		h.Write([]byte(entry.LineageTree))
	}
	if entry.RootAgentID != "" {
		h.Write([]byte(entry.RootAgentID))
	}
	if entry.GrantID != "" {
		h.Write([]byte(entry.GrantID))
	}
	if entry.ProcessPID != 0 {
		h.Write([]byte(strconv.Itoa(entry.ProcessPID)))
	}
	if len(entry.DefenseObservations) > 0 {
		raw, _ := json.Marshal(entry.DefenseObservations)
		h.Write([]byte("\x00bap-defense-observations\x00"))
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Log records an AuditEntry to the specified log file in JSON Lines format.
// It accepts either *AuditEntry or AuditEntry.
// It computes a sequential SHA-256 hash linked to the previous entry,
// guaranteeing cryptographic tamper evidence for local audit storage.
func Log(entryInput any, logPath string) error {
	if logPath == "off" || logPath == "none" {
		return nil
	}
	if logPath == "" {
		logPath = DefaultLogPath()
	}

	var entry *AuditEntry
	switch v := entryInput.(type) {
	case *AuditEntry:
		entry = v
	case AuditEntry:
		entry = &v
	default:
		return fmt.Errorf("unsupported entry type")
	}
	// Sync minimization belongs at the transport boundary, never at local capture.
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	local, err := httptransport.CaptureLocalJSON(raw)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(local, entry); err != nil {
		return err
	}

	mu.Lock()
	defer mu.Unlock()

	// Ensure parent directory exists
	dir := filepath.Dir(logPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}

	if entry.EventID == "" {
		entry.EventID = GenerateEventID()
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}

	// The in-process mutex does not protect against several bapedge/interceptor processes
	// appending at once (read-tail-then-append would fork the hash chain). Serialize across
	// processes with a lock file; on timeout, still log (best effort) rather than drop audit.
	release := acquireLogLock(logPath)
	defer release()

	// Determine previous hash from existing file tail
	lastHash, err := lastAuditHash(logPath)
	if err != nil {
		return err
	}

	entry.PreviousHash = lastHash
	entry.EntryHash = ComputeEntryHash(*entry, lastHash)

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()

	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	data = append(data, '\n')
	// An interrupted previous append must not swallow this queued event by
	// concatenating two JSON objects. Preserve the damaged tail for diagnosis,
	// but start the new durable record on its own line.
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			data = append([]byte{'\n'}, data...)
		}
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// lastAuditHash reads backwards from the tail, under the existing cross-process
// append lock. Normal appends read one block regardless of the spool's size;
// large entries and an interrupted/malformed tail still find the prior record.
func lastAuditHash(path string) (string, error) {
	const genesis = "genesis-ltd-local"
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return genesis, nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	position := info.Size()
	var pending []byte
	for position > 0 {
		size := int64(8192)
		if position < size {
			size = position
		}
		position -= size
		block := make([]byte, size)
		if _, err := f.ReadAt(block, position); err != nil && err != io.EOF {
			return "", err
		}
		pending = append(block, pending...)
		for {
			cut := bytes.LastIndexByte(pending, '\n')
			if cut < 0 {
				break
			}
			line := pending[cut+1:]
			if len(bytes.TrimSpace(line)) > 0 {
				var entry AuditEntry
				if json.Unmarshal(line, &entry) == nil && entry.EntryHash != "" {
					return entry.EntryHash, nil
				}
			}
			pending = pending[:cut]
		}
	}
	var entry AuditEntry
	if json.Unmarshal(pending, &entry) == nil && entry.EntryHash != "" {
		return entry.EntryHash, nil
	}
	return genesis, nil
}

// acquireLogLock takes an exclusive cross-process lock for appending to logPath using an
// O_EXCL lock file. A lock older than staleAfter (crashed holder) is broken. It always
// returns a release func; if the lock cannot be taken before the deadline the caller
// proceeds unlocked so audit records are never dropped.
func acquireLogLock(logPath string) func() {
	release, _ := acquireLogLockRequired(logPath)
	if release == nil {
		return func() {}
	}
	return release
}

// Pruning must never proceed unlocked: retaining an acknowledged duplicate is
// safer than racing a different process's newly appended offline evidence.
func acquireLogLockRequired(logPath string) (func(), error) {
	const (
		timeout    = 5 * time.Second
		staleAfter = 10 * time.Second
	)
	lockPath := logPath + ".lock"
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = f.WriteString(strconv.Itoa(os.Getpid()))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > staleAfter {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("audit spool is busy; retaining pending evidence")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// VerifyLocalLog checks the cryptographic integrity of the local JSONL log.
// It verifies that each entry hash correctly links to the previous entry
// and matches the computed digest over the entry contents.
func VerifyLocalLog(logPath string) (bool, int, error) {
	if logPath == "" {
		logPath = DefaultLogPath()
	}

	mu.Lock()
	defer mu.Unlock()

	info, err := os.Stat(logPath)
	if os.IsNotExist(err) || (err == nil && info.Size() == 0) {
		return true, 0, nil // Empty or missing log is considered valid
	}
	if err != nil {
		// Fallback to local workspace audit log if ~/.bapstate is isolated or inaccessible
		for _, fallback := range []string{filepath.Join(".bapstate", "audit.jsonl"), filepath.Join(".bap", "audit.jsonl"), "audit.jsonl"} {
			if fi, lErr := os.Stat(fallback); lErr == nil {
				logPath = fallback
				info = fi
				err = nil
				break
			}
		}
		if err != nil {
			return true, 0, nil // Uninitialized log is considered valid genesis state
		}
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		return false, 0, err
	}

	lines := bytes.Split(bytes.TrimSpace(content), []byte("\n"))
	expectedPrev := "genesis-ltd-local"
	count := 0

	for i, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}

		var entry AuditEntry
		if err := json.Unmarshal(trimmed, &entry); err != nil {
			return false, i + 1, fmt.Errorf("invalid json on line %d: %w", i+1, err)
		}

		// Backward compatibility for unhashed legacy entries
		if entry.EntryHash == "" {
			count++
			continue
		}

		// Support explicit genesis blocks initiating new sessions
		if entry.PreviousHash == "genesis-ltd-local" {
			expectedPrev = "genesis-ltd-local"
		}

		if entry.PreviousHash != expectedPrev {
			return false, i + 1, fmt.Errorf("tamper alert at line %d: broken chain - expected previous_hash %s, got %s", i+1, expectedPrev, entry.PreviousHash)
		}

		computed := ComputeEntryHash(entry, expectedPrev)
		if entry.EntryHash != computed {
			return false, i + 1, fmt.Errorf("tamper alert at line %d: entry_hash mismatch (content modified)", i+1)
		}

		expectedPrev = entry.EntryHash
		count++
	}

	return true, count, nil
}

// RemoveEntry removes a specific entry by event_id after confirmed server transmission.
// If no entries remain, it truncates the file to 0 bytes, removing storage burden from edge devices.
func RemoveEntry(eventID string, logPath string) error {
	if eventID == "" {
		return nil
	}
	return RemoveEntries(map[string]struct{}{eventID: {}}, logPath)
}

// RemoveEntries removes multiple entries by event_id in a single atomic pass.
func RemoveEntries(eventIDs map[string]struct{}, logPath string) error {
	if len(eventIDs) == 0 || logPath == "off" || logPath == "none" {
		return nil
	}
	if logPath == "" {
		logPath = DefaultLogPath()
	}

	mu.Lock()
	defer mu.Unlock()
	// A missing spool needs no lock directory and no housekeeping files.
	if _, err := os.Stat(logPath); os.IsNotExist(err) {
		return nil
	}
	release, err := acquireLogLockRequired(logPath)
	if err != nil {
		return err
	}
	defer release()

	content, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	lines := bytes.Split(bytes.TrimSpace(content), []byte("\n"))
	var remainingLines [][]byte

	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var entry struct {
			EventID string `json:"event_id"`
		}
		if err := json.Unmarshal(trimmed, &entry); err == nil && entry.EventID != "" {
			if _, remove := eventIDs[entry.EventID]; remove {
				continue
			}
		}
		remainingLines = append(remainingLines, line)
	}

	if len(remainingLines) == 0 {
		return replacePendingLog(logPath, nil)
	}

	var buf bytes.Buffer
	for _, l := range remainingLines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	return replacePendingLog(logPath, buf.Bytes())
}

// Stage and sync before atomic replacement. A crash before the rename leaves
// the original pending ledger intact. Normal completion removes staging files.
func replacePendingLog(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".pending-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replacePendingFile(tmp, path)
}

// ReadEntries parses and returns all valid AuditEntry records from the given logPath.
func ReadEntries(logPath string) ([]AuditEntry, error) {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	mu.Lock()
	defer mu.Unlock()

	info, err := os.Stat(logPath)
	if os.IsNotExist(err) || (err == nil && info.Size() == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		return nil, err
	}

	lines := bytes.Split(bytes.TrimSpace(content), []byte("\n"))
	var entries []AuditEntry
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal(trimmed, &entry); err == nil {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}
