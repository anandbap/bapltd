package history

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
)

func rowFromAudit(a audit.AuditEntry) Row {
	return Row{
		EventID: a.EventID, SessionID: a.SessionID, Source: a.Source, Layer: a.ReportingLayer,
		Executable: a.Executable, FullCommand: a.FullCommand, Decision: a.Decision,
		PolicyDecision: a.PolicyDecision, Approval: a.Approval, GrantID: a.GrantID, Reason: a.Reason,
		Concept: a.ZSPConcept, Action: a.CanonicalAction, Resource: a.CanonicalResource,
		UserPrompt: a.UserPrompt, PromptHash: a.PromptHash, UserEmail: a.UserEmail,
		PromptCaptured: a.UserPrompt != "", Time: a.Timestamp, ExitCode: a.ExitCode,
		Narrowed: a.NarrowingApplied, ApprovalDetail: a.ApprovalDetail,
	}
}

// scanAudit streams the audit log, calling fn for every well-formed row. A damaged line is skipped:
// a history must still show everything around it.
func scanAudit(path string, fn func(audit.AuditEntry)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// A recovery-archive line wraps the entry as {"epoch","entry"}: every event the daemon has already
		// uploaded lives there, so a reader that skipped it would see almost nothing of what ran.
		var wrapped struct {
			audit.AuditEntry
			Entry *audit.AuditEntry `json:"entry"`
		}
		if json.Unmarshal([]byte(line), &wrapped) != nil {
			continue
		}
		a := wrapped.AuditEntry
		if wrapped.Entry != nil {
			a = *wrapped.Entry
		}
		fn(a)
	}
	return sc.Err()
}

// SessionSummary is one line of the session list.
type SessionSummary struct {
	SessionID string  `json:"session_id"`
	Source    string  `json:"source,omitempty"`
	First     string  `json:"first"`
	Last      string  `json:"last"`
	Summary   Summary `json:"summary"`
}

// scanAuditWithArchives streams logPath and any sibling recovery archives
// (<logPath>.recovery-*.jsonl), deduplicating by EventID when present.
func scanAuditWithArchives(logPath string, fn func(audit.AuditEntry)) error {
	paths := []string{}
	if archives, err := filepath.Glob(logPath + ".recovery-*.jsonl"); err == nil {
		sort.Strings(archives)
		paths = append(paths, archives...)
	}
	paths = append(paths, logPath)

	seen := map[string]bool{}
	opened := 0
	var firstErr error
	for _, p := range paths {
		err := scanAudit(p, func(a audit.AuditEntry) {
			if a.EventID != "" {
				if seen[a.EventID] {
					return
				}
				seen[a.EventID] = true
			}
			fn(a)
		})
		if err == nil {
			opened++
			continue
		}
		if os.IsNotExist(err) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return err
	}
	if opened == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

// ListLocal summarises the sessions in the local audit log and its recovery archives, newest first.
func ListLocal(logPath string, limit int) ([]SessionSummary, error) {
	rows := map[string][]Row{}
	err := scanAuditWithArchives(logPath, func(a audit.AuditEntry) {
		if a.SessionID != "" {
			rows[a.SessionID] = append(rows[a.SessionID], rowFromAudit(a))
		}
	})
	if err != nil {
		return nil, err
	}
	var out []SessionSummary
	for id, r := range rows {
		t := Build(id, r, nil, Options{Origin: "local"})
		out = append(out, SessionSummary{SessionID: id, Source: t.Source, First: t.Started, Last: t.Ended, Summary: t.Summary})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ApprovalEntries turns raised approval requests for a session into timeline entries: one when the
// request was raised, one when a human decided it.
func ApprovalEntries(reqs []authz.PendingApproval, sessionID string) []Entry {
	var out []Entry
	for _, p := range reqs {
		if p.SessionID != sessionID && p.RequestingSessionID != sessionID {
			continue
		}
		what := p.Command
		if what == "" {
			what = strings.Join(p.Actions, ",") + " " + strings.Join(p.Resources, ",")
		}
		out = append(out, Entry{
			Time: p.CreatedAt.UTC().Format(time.RFC3339Nano), Kind: "approval", Layer: "zsp",
			Attempted: "approval requested: " + clip(what, 200), PolicyDecision: "approval_required",
			Decision: "pending_approval", Outcome: OutcomePending, BAP: BAPHeld, Reason: clip(p.Reason, 300),
			EventID: p.ID, Command: p.Command,
		})
		switch p.Status {
		case "approved", "denied":
			at := p.DecidedAt
			if at.IsZero() {
				at = p.CreatedAt
			}
			e := Entry{
				Time: at.UTC().Format(time.RFC3339Nano), Kind: "approval", Layer: "zsp",
				Attempted: "approval " + p.Status + " (" + p.ID + ")", PolicyDecision: "approval_required",
				Decision: p.Status, GrantID: p.GrantID, EventID: p.ID + "-decision", Command: p.Command,
			}
			if p.Status == "approved" {
				e.Outcome, e.Approval, e.BAP = OutcomeAllowed, "human", BAPApproved
			} else {
				e.Outcome, e.BAP = OutcomePrevented, BAPBlocked
			}
			out = append(out, e)
		}
	}
	return out
}

// spooled reads hook records that the daemon has not yet moved into the audit log.
func spooled(dir, sessionID string) []audit.AuditEntry {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []audit.AuditEntry
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil || len(data) > 64<<10 {
			continue
		}
		var a audit.AuditEntry
		if json.Unmarshal(data, &a) == nil && a.SessionID == sessionID && a.EventID != "" {
			out = append(out, a)
		}
	}
	return out
}

// LocalSources names where a local timeline is read from.
type LocalSources struct {
	AuditLog string
	ZSPDir   string // approval requests
	SpoolDir string // hook evidence not yet collected
}

// BuildLocal assembles the timeline of a session from this machine's records. The session id may be
// a unique prefix. ShowText is true for the local user, who owns these records; the audit log
// already carries prompt text only when prompt capture was on.
func BuildLocal(src LocalSources, sessionID string, opts Options) (*Timeline, error) {
	opts.Origin = "local"
	var rows []Row
	ids := map[string]bool{}
	err := scanAuditWithArchives(src.AuditLog, func(a audit.AuditEntry) {
		if a.SessionID == "" {
			return
		}
		if a.SessionID == sessionID || (len(sessionID) >= 6 && strings.HasPrefix(a.SessionID, sessionID)) {
			ids[a.SessionID] = true
			rows = append(rows, rowFromAudit(a))
		}
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(ids) > 1 {
		return nil, fmt.Errorf("session id %q matches %d sessions; give more characters", sessionID, len(ids))
	}
	for id := range ids {
		sessionID = id
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r.EventID] = true
	}
	for _, a := range spooled(src.SpoolDir, sessionID) {
		if !have[a.EventID] {
			rows = append(rows, rowFromAudit(a))
		}
	}
	var extra []Entry
	if reqs, err := authz.ListPendingApprovals(src.ZSPDir); err == nil {
		extra = ApprovalEntries(reqs, sessionID)
	}
	return Build(sessionID, rows, extra, opts), nil
}
