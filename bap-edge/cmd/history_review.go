package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/history"
	"bap-edge/internal/state"
)

// parseSince accepts Go durations plus a day suffix ("7d").
func parseSince(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return time.Time{}, fmt.Errorf("--since %q: want a duration like 24h or 7d", s)
		}
		return now.Add(-time.Duration(n) * 24 * time.Hour), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return time.Time{}, fmt.Errorf("--since %q: want a duration like 24h or 7d", s)
	}
	return now.Add(-d), nil
}

// discoverLedgers finds every audit ledger this machine has written: the state directory, the
// workspace, and the home directory, including recovery copies. The ledger is spread across them, so
// reviewing only the default file would hide events.
func discoverLedgers(explicit string) []string {
	if explicit != "" {
		// A ledger and its recovery archives are one record: the daemon moves each uploaded event into
		// the archive, so the file alone holds only what has not been sent yet.
		files := []string{explicit}
		if archives, err := filepath.Glob(explicit + ".recovery-*.jsonl"); err == nil {
			sort.Strings(archives)
			files = append(files, archives...)
		}
		return files
	}
	dirs := []string{filepath.Dir(audit.DefaultLogPath()), state.Dir(), filepath.Join(authz.GetWorkspaceRoot(), ".bapstate"), authz.GetWorkspaceRoot()}
	if home, err := state.ProfileHome(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".bapstate"))
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		for _, pat := range []string{"audit.jsonl*", "ltd-audit.jsonl*"} {
			matches, _ := filepath.Glob(filepath.Join(d, pat))
			for _, m := range matches {
				if strings.HasSuffix(m, ".cursor") { // replay bookkeeping, not a ledger
					continue
				}
				abs, err := filepath.Abs(m)
				if err != nil || seen[strings.ToLower(abs)] {
					continue
				}
				if info, err := os.Stat(abs); err != nil || info.IsDir() {
					continue
				}
				seen[strings.ToLower(abs)] = true
				out = append(out, abs)
			}
		}
	}
	sort.Strings(out)
	return out
}

func runHistoryReview(out io.Writer, explicitLog, since string, asJSON bool) error {
	now := time.Now()
	cutoff, err := parseSince(since, now)
	if err != nil {
		return err
	}
	ledgers := discoverLedgers(explicitLog)
	if len(ledgers) == 0 {
		fmt.Fprintln(out, "No audit ledger found: nothing has been recorded on this machine.")
		return nil
	}
	seen := map[string]bool{}
	var rows []history.Row
	for _, l := range ledgers {
		_ = history.ScanAudit(l, func(a audit.AuditEntry) {
			key := a.EventID
			if key == "" {
				key = fmt.Sprintf("%s|%s|%d", a.SessionID, a.FullCommand, a.Timestamp.UnixNano())
			}
			if seen[key] { // recovery copies repeat events
				return
			}
			seen[key] = true
			rows = append(rows, history.RowFromAudit(a))
		})
	}
	rep := history.Review(rows, history.ReviewOptions{Since: cutoff})
	if len(ledgers) > 1 {
		rep.Findings = append(rep.Findings, history.Finding{Severity: history.SeverityInfo, Kind: "ledger_fragmented",
			Detail:  fmt.Sprintf("the audit ledger is spread across %d file(s); events in one file are invisible to a review of another", len(ledgers)),
			Suggest: "review with --audit-log <file> to inspect one, and keep a single state directory per machine"})
	}
	// Layer 1 can be off with no event to show it. Say so when a registered hook cannot run.
	hookProblems, _ := currentHookCommandCheck(authz.GetWorkspaceRoot())
	rep.Findings = append(rep.Findings, hookCommandFindings(hookProblems)...)
	for _, h := range findHealIssues(currentHealEnv()) {
		if h.ID == "HEAL-001" { // already reported above, with the hook detail
			continue
		}
		rep.Findings = append(rep.Findings, history.Finding{Severity: history.SeverityInfo, Kind: "heal_available",
			Detail: h.ID + ": " + h.Title, Suggest: "run `bapedge heal` in your own terminal"})
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"ledgers": ledgers, "review": rep})
	}
	history.RenderReview(out, rep, ledgers)
	return nil
}
