package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/state"
)

// `bapedge heal` repairs what BAP itself left broken. Other components report a problem with an id and
// say "run: bapedge heal"; only a human running heal changes anything.
//
// Rules (docs/DEFENSE_IN_DEPTH_AND_POLICY_PROTECTION.md, "assume any layer can be absent"):
//   - Dry run by default. Nothing changes without --apply.
//   - Human only. --apply is refused inside an agent session; an agent may list the problems and tell
//     the user to run heal, never run it.
//   - Nothing is deleted. Anything moved goes to <state>/quarantine/<time>/ with a manifest.
//   - Class "debris" (BAP-owned leftovers) is applied directly. Class "config" (hook settings, which
//     decide whether Layer 1 runs at all) also needs the same one-time terminal code as an approval.
//   - Every applied fix is written to the audit ledger with who ran it.

type healClass string

const (
	healDebris healClass = "debris"
	healConfig healClass = "config"
)

// healIssue is one problem and the fix for it.
type healIssue struct {
	ID     string    `json:"id"`
	Class  healClass `json:"class"`
	Title  string    `json:"title"`
	Detail []string  `json:"detail"`
	Fix    string    `json:"fix"`
	// Paths are what the fix touches; the human sees them before agreeing.
	Paths []string `json:"paths"`

	apply func(q *quarantine) error
}

// healEnv is everything a check reads, so tests can point it at a temporary directory.
type healEnv struct {
	Home      string
	Workspace string
	StateDir  string
	ZSPDir    string
	UserBin   string
	Now       time.Time
	LookPath  func(string) (string, error)
	Dial      func(addr string) error
}

func currentHealEnv() healEnv {
	home, _ := os.UserHomeDir()
	userBin := filepath.Join(home, "bin")
	if runtime.GOOS != "windows" {
		userBin = filepath.Join(home, ".local", "bin")
	}
	return healEnv{
		Home: home, Workspace: authz.GetWorkspaceRoot(), StateDir: state.Dir(), ZSPDir: authz.ResolveZSPDir(),
		UserBin: userBin, Now: time.Now(), LookPath: exec.LookPath,
		Dial: func(a string) error {
			c, err := net.DialTimeout("tcp", a, 400*time.Millisecond)
			if err != nil {
				return err
			}
			return c.Close()
		},
	}
}

// ---- quarantine: nothing is ever deleted ----

type quarantine struct {
	dir   string
	moved []quarantineEntry
}

type quarantineEntry struct {
	From string `json:"from"`
	To   string `json:"to"`
	Why  string `json:"why"`
}

func newQuarantine(stateDir string, now time.Time) *quarantine {
	return &quarantine{dir: filepath.Join(stateDir, "quarantine", now.UTC().Format("20060102T150405Z"))}
}

// take moves path into the quarantine folder and records it. A copy plus remove covers a move across volumes.
func (q *quarantine) take(path, why string) error {
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return err
	}
	to := filepath.Join(q.dir, fmt.Sprintf("%03d-%s", len(q.moved)+1, filepath.Base(path)))
	if err := os.Rename(path, to); err != nil {
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return err
		}
		if werr := os.WriteFile(to, data, 0o600); werr != nil {
			return werr
		}
		if rmErr := os.Remove(path); rmErr != nil {
			return rmErr
		}
	}
	q.moved = append(q.moved, quarantineEntry{From: path, To: to, Why: why})
	return nil
}

// keepCopy saves a copy of a file that is about to be rewritten in place.
func (q *quarantine) keepCopy(path, why string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return err
	}
	to := filepath.Join(q.dir, fmt.Sprintf("%03d-%s.before", len(q.moved)+1, filepath.Base(path)))
	if err := os.WriteFile(to, data, 0o600); err != nil {
		return err
	}
	q.moved = append(q.moved, quarantineEntry{From: path, To: to, Why: why})
	return nil
}

func (q *quarantine) writeManifest() error {
	if len(q.moved) == 0 {
		return nil
	}
	body, err := json.MarshalIndent(q.moved, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(q.dir, "manifest.json"), body, 0o600)
}

// ---- checks ----

func findHealIssues(env healEnv) []healIssue {
	var out []healIssue
	out = append(out, healHookCommands(env)...)
	out = append(out, healHookEvidence(env)...)
	out = append(out, healOrphanCursors(env)...)
	out = append(out, healExpiredApprovals(env)...)
	out = append(out, healStaleIdentityAddr(env)...)
	out = append(out, healOutdatedHookCopies(env)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// HEAL-001: a registered hook command does not exist. Layer 1 is silently off for that event.
func healHookCommands(env healEnv) []healIssue {
	adapter := filepath.Join(env.UserBin, "plugins", "claude", "scripts", "bap-hook-adapter")
	if runtime.GOOS == "windows" {
		adapter += ".exe"
	}
	haveAdapter := false
	if info, err := os.Stat(adapter); err == nil && !info.IsDir() {
		haveAdapter = true
	}
	var files []string
	for _, f := range hookSettingsFiles(env.Workspace, env.Home) {
		if data, err := os.ReadFile(f); err == nil && strings.Contains(string(data), `"hooks"`) {
			files = append(files, f)
		}
	}
	byFile := map[string][]hookProblem{}
	for _, p := range checkHookCommands(files, env.LookPath) {
		byFile[p.Settings] = append(byFile[p.Settings], p)
	}
	var out []healIssue
	for _, f := range files {
		problems := byFile[f]
		if len(problems) == 0 {
			continue
		}
		file, probs := f, problems
		detail := make([]string, 0, len(probs))
		for _, p := range probs {
			detail = append(detail, fmt.Sprintf("%s runs %s (%s)", p.Event, p.Command, p.Why))
		}
		fix := "remove the dead hook entries (a hook that cannot run protects nothing); then run `bapedge setup` to install the integration"
		if haveAdapter {
			fix = "point each dead hook at " + adapter + " with --client claude --event <event>, the same call the Claude plugin makes"
		}
		out = append(out, healIssue{
			ID: "HEAL-001", Class: healConfig, Title: "hooks registered in " + file + " point at files that do not exist",
			Detail: detail, Fix: fix, Paths: []string{file},
			apply: func(q *quarantine) error { return rewriteDeadHooks(file, probs, adapter, haveAdapter, q) },
		})
	}
	return out
}

// rewriteDeadHooks repoints or removes the dead hook entries and leaves everything else in the file as it was.
func rewriteDeadHooks(file string, probs []hookProblem, adapter string, haveAdapter bool, q *quarantine) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("%s is not valid JSON, so heal will not rewrite it: %w", file, err)
	}
	dead := map[string]bool{}
	for _, p := range probs {
		dead[p.Event+"\x00"+p.Command] = true
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for event, raw := range hooks {
		groups, _ := raw.([]any)
		var keptGroups []any
		for _, g := range groups {
			group, ok := g.(map[string]any)
			if !ok {
				keptGroups = append(keptGroups, g)
				continue
			}
			entries, _ := group["hooks"].([]any)
			var keptEntries []any
			for _, e := range entries {
				entry, ok := e.(map[string]any)
				cmd, _ := entry["command"].(string)
				if !ok || !dead[event+"\x00"+strings.TrimSpace(cmd)] {
					keptEntries = append(keptEntries, e)
					continue
				}
				if haveAdapter {
					entry["command"] = adapter
					entry["args"] = []any{"--client", "claude", "--event", event}
					keptEntries = append(keptEntries, entry)
				}
			}
			if len(keptEntries) > 0 {
				group["hooks"] = keptEntries
				keptGroups = append(keptGroups, group)
			}
		}
		if len(keptGroups) > 0 {
			hooks[event] = keptGroups
		} else {
			delete(hooks, event)
		}
	}
	if len(hooks) == 0 {
		delete(doc, "hooks")
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := q.keepCopy(file, "settings before heal rewrote dead hook commands"); err != nil {
		return err
	}
	tmp := file + ".heal-tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// HEAL-002: files in hook-evidence that can never be drained. collectHookEvidence skips them forever.
func healHookEvidence(env healEnv) []healIssue {
	dir := filepath.Join(env.StateDir, "hook-evidence")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var bad, why []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			bad, why = append(bad, p), append(why, "a folder where only event files belong")
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.Size() > 64<<10 {
			bad, why = append(bad, p), append(why, "larger than the 64 KB limit, so it is never read")
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var entry audit.AuditEntry
		if json.Unmarshal(data, &entry) != nil {
			bad, why = append(bad, p), append(why, "not valid JSON")
		} else if entry.SessionID == "" || entry.EventID == "" || entry.ReportingLayer != "hook" {
			bad, why = append(bad, p), append(why, "missing its session, event id or hook layer")
		}
	}
	if len(bad) == 0 {
		return nil
	}
	detail := make([]string, len(bad))
	for i := range bad {
		detail[i] = fmt.Sprintf("%s: %s", filepath.Base(bad[i]), why[i])
	}
	paths, reasons := bad, why
	return []healIssue{{
		ID: "HEAL-002", Class: healDebris, Title: fmt.Sprintf("%d malformed hook event file(s) can never be recorded", len(bad)),
		Detail: detail, Fix: "move them to the quarantine folder", Paths: paths,
		apply: func(q *quarantine) error {
			for i, p := range paths {
				if err := q.take(p, reasons[i]); err != nil {
					return err
				}
			}
			return nil
		},
	}}
}

// HEAL-003: a replay cursor whose archive is gone. It can only mislead the next replay.
func healOrphanCursors(env healEnv) []healIssue {
	dirs := []string{env.StateDir, filepath.Join(env.Home, ".bapstate"), filepath.Join(env.Workspace, ".bapstate"), env.Workspace}
	seen := map[string]bool{}
	var orphans []string
	for _, d := range dirs {
		matches, _ := filepath.Glob(filepath.Join(d, "*.jsonl.cursor"))
		for _, m := range matches {
			abs, err := filepath.Abs(m)
			if err != nil || seen[strings.ToLower(abs)] {
				continue
			}
			seen[strings.ToLower(abs)] = true
			if _, err := os.Stat(strings.TrimSuffix(abs, ".cursor")); os.IsNotExist(err) {
				orphans = append(orphans, abs)
			}
		}
	}
	if len(orphans) == 0 {
		return nil
	}
	detail := make([]string, len(orphans))
	for i, o := range orphans {
		detail[i] = filepath.Base(o) + ": its archive no longer exists"
	}
	paths := orphans
	return []healIssue{{
		ID: "HEAL-003", Class: healDebris, Title: fmt.Sprintf("%d replay cursor(s) point at an archive that is gone", len(orphans)),
		Detail: detail, Fix: "move them to the quarantine folder", Paths: paths,
		apply: func(q *quarantine) error {
			for _, p := range paths {
				if err := q.take(p, "orphan replay cursor"); err != nil {
					return err
				}
			}
			return nil
		},
	}}
}

// HEAL-004: approval requests that expired without anyone deciding them. They are never deciding anything again.
func healExpiredApprovals(env healEnv) []healIssue {
	reqs, err := authz.ListPendingApprovals(env.ZSPDir)
	if err != nil {
		return nil
	}
	var ids, paths, detail []string
	for _, r := range reqs {
		if r.Status == "pending" && env.Now.After(r.ExpiresAt) {
			ids = append(ids, r.ID)
			paths = append(paths, authz.ApprovalFilePath(env.ZSPDir, r.ID))
			detail = append(detail, fmt.Sprintf("%s expired %s without a decision", r.ID, r.ExpiresAt.UTC().Format(time.RFC3339)))
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return []healIssue{{
		ID: "HEAL-004", Class: healDebris, Title: fmt.Sprintf("%d approval request(s) expired and still show as pending", len(ids)),
		Detail: detail, Fix: "move them to the quarantine folder (they cannot be approved any more)", Paths: paths,
		apply: func(q *quarantine) error {
			for _, p := range paths {
				if err := q.take(p, "approval request expired undecided"); err != nil {
					return err
				}
			}
			return nil
		},
	}}
}

// HEAL-005: identity.addr names a service that is no longer listening.
func healStaleIdentityAddr(env healEnv) []healIssue {
	file := filepath.Join(env.StateDir, "identity.addr")
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	addr := strings.TrimSpace(string(raw))
	if addr == "" || env.Dial == nil || env.Dial(addr) == nil {
		return nil
	}
	return []healIssue{{
		ID: "HEAL-005", Class: healDebris, Title: "the recorded identity service address is stale",
		Detail: []string{fmt.Sprintf("identity.addr says %s, but nothing is listening there", addr)},
		Fix:    "move the stale address aside; `bapedge identity serve` writes a fresh one", Paths: []string{file},
		apply: func(q *quarantine) error { return q.take(file, "identity service no longer listening") },
	}}
}

// HEAL-006: a plugin's hook runs its own copy of bapedge, which only plugin setup refreshes. A copy left
// behind by an upgrade keeps enforcing the old rules without saying so. Only Windows has these .exe copies.
// shortcut: looks under the user bin folder only, add other plugin folders if setup starts writing there.
func healOutdatedHookCopies(env healEnv) []healIssue {
	installed := filepath.Join(env.UserBin, "bapedge.exe")
	want, err := os.ReadFile(installed)
	if err != nil {
		return nil
	}
	copies, _ := filepath.Glob(filepath.Join(env.UserBin, "plugins", "*", "scripts", "bap-hook-adapter.exe"))
	var stale, detail []string
	for _, c := range copies {
		if have, err := os.ReadFile(c); err == nil && !bytes.Equal(have, want) {
			stale = append(stale, c)
			detail = append(detail, c+" differs from "+installed)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	return []healIssue{{
		ID: "HEAL-006", Class: healConfig, Title: fmt.Sprintf("%d hook program copy(ies) differ from the installed bapedge", len(stale)),
		Detail: detail, Fix: "copy " + installed + " over each of them (the old copy is kept in quarantine)", Paths: stale,
		apply: func(q *quarantine) error {
			for _, c := range stale {
				if err := q.keepCopy(c, "hook program before heal refreshed it"); err != nil {
					return err
				}
				if err := syncBinaryIfChanged(installed, c); err != nil {
					return err
				}
			}
			return nil
		},
	}}
}

// ---- reporting used by status, the review and doctor ----

// healHintLines is the "SELF-HEAL" section of status.
func healHintLines(issues []healIssue) []string {
	if len(issues) == 0 {
		return []string{"    Nothing to heal"}
	}
	lines := make([]string, 0, len(issues)+2)
	for _, i := range issues {
		lines = append(lines, fmt.Sprintf("    %s [%s] %s", i.ID, i.Class, i.Title))
	}
	lines = append(lines, "    Run `bapedge heal` in your own terminal to see the fixes, then `bapedge heal --apply`.")
	return lines
}

// ---- the command ----

// healHumanChallenge is the same terminal one-time-code challenge approvals use. Tests replace it.
var healHumanChallenge = humanApprovalChallengeWithReader

// RunHeal implements `bapedge heal [--apply] [--json]`.
func RunHeal(args []string) error {
	return runHeal(args, os.Stdout, currentHealEnv(), bufio.NewReader(os.Stdin), healAuditSink)
}

func runHeal(args []string, out io.Writer, env healEnv, in *bufio.Reader, record func(id, detail string)) error {
	fs := flag.NewFlagSet("heal", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	apply := fs.Bool("apply", false, "make the fixes (default is to show them)")
	asJSON := fs.Bool("json", false, "print the problems as JSON")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("usage: bapedge heal [--apply] [--json]: %w", err)
	}
	issues := findHealIssues(env)
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"issues": issues, "applied": false})
	}
	if len(issues) == 0 {
		fmt.Fprintln(out, "Nothing to heal: every check passed.")
		return nil
	}
	fmt.Fprintf(out, "BAP HEAL - %d problem(s) found\n", len(issues))
	for _, i := range issues {
		fmt.Fprintf(out, "\n%s [%s] %s\n", i.ID, i.Class, i.Title)
		for _, d := range i.Detail {
			fmt.Fprintf(out, "    - %s\n", d)
		}
		fmt.Fprintf(out, "  Fix: %s\n", i.Fix)
	}
	if !*apply {
		fmt.Fprintln(out, "\nNothing was changed. To make these fixes, run in your own terminal: bapedge heal --apply")
		fmt.Fprintln(out, "Debris is moved to the quarantine folder (nothing is deleted); config fixes ask for a one-time code or your passkey.")
		return nil
	}
	if err := refuseAgentContext("healing changes BAP's own files and is a human-operator action; it cannot run inside an agent session"); err != nil {
		return err
	}
	q := newQuarantine(env.StateDir, env.Now)
	var configIssues []healIssue
	failed := 0
	for _, i := range issues {
		if i.Class == healConfig {
			configIssues = append(configIssues, i)
			continue
		}
		failed += applyHeal(out, i, q, record)
	}
	if len(configIssues) > 0 {
		var actions, resources []string
		for _, i := range configIssues {
			actions = append(actions, "heal:"+i.ID)
			resources = append(resources, i.Paths...)
		}
		const what = "change BAP hook settings or hook programs (originals are kept in quarantine)"
		confirmed := false
		if passkeys, _ := approvalPasskeys(); passkeys {
			if _, err := confirmByPasskey("heal", actions, resources, "heal: "+what, 0); err != nil {
				fmt.Fprintln(out, err)
			} else {
				confirmed = true
			}
		} else {
			confirmed = healHumanChallenge("heal", actions, resources, what, in)
		}
		if confirmed {
			for _, i := range configIssues {
				failed += applyHeal(out, i, q, record)
			}
		} else {
			fmt.Fprintf(out, "\nSkipped %d config fix(es): the approval was not given (a one-time code in a terminal, or your passkey). Nothing in those files changed.\n", len(configIssues))
			failed += len(configIssues)
		}
	}
	if err := q.writeManifest(); err != nil {
		return err
	}
	if len(q.moved) > 0 {
		fmt.Fprintf(out, "\nEverything set aside is in %s (see manifest.json there).\n", q.dir)
	}
	if failed > 0 {
		return errors.New("some fixes were not applied; see above")
	}
	return nil
}

func applyHeal(out io.Writer, i healIssue, q *quarantine, record func(id, detail string)) int {
	before := len(q.moved)
	if err := i.apply(q); err != nil {
		fmt.Fprintf(out, "\n%s FAILED: %v\n", i.ID, err)
		return 1
	}
	fmt.Fprintf(out, "\n%s fixed (%d item(s) set aside or saved)\n", i.ID, len(q.moved)-before)
	if record != nil {
		record(i.ID, fmt.Sprintf("%s: %s", i.Title, i.Fix))
	}
	return 0
}

// healAuditSink writes one ledger row per fix, naming who ran it. It never runs under `go test`.
func healAuditSink(id, detail string) {
	if flag.Lookup("test.v") != nil || os.Getenv("BAP_TEST_MODE") == "1" {
		return
	}
	entry := audit.AuditEntry{
		EventID: fmt.Sprintf("heal-%s-%d", id, time.Now().UnixNano()), ReportingLayer: "broker",
		Timestamp: time.Now().UTC(), Source: "heal", ClientPID: os.Getpid(), Executable: "heal",
		FullCommand: "bapedge heal --apply " + id, Decision: "observed",
		Reason: fmt.Sprintf("heal_applied by=%s %s", approvalActor(), detail),
	}
	entry.UserID, entry.UserEmail, entry.SPIFFEID = resolveLocalIdentity()
	_ = audit.Log(&entry, audit.DefaultLogPath())
}
