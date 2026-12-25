package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/history"
	"bap-edge/internal/state"
)

// historyRemoteCall is the control plane request, replaceable in tests.
var historyRemoteCall = controlPlaneCall

// RunHistory shows what happened in agent sessions: what was attempted, what policy wanted, what
// BAP did, and who approved. It reads, and never changes policy.
//
//	bapedge history                     recent sessions on this machine
//	bapedge history <session-id>        the full timeline of one session, then suggestions
//	bapedge history <session-id> --suggest   only the suggestions
//
// It works offline from the local audit log. A session this machine has no record of is fetched from
// the control plane when the machine is enrolled; the control plane only returns sessions this
// machine owns.
func RunHistory(args []string) error { return runHistory(args, os.Stdout) }

func runHistory(args []string, out io.Writer) error {
	// Flags may follow the session id, as in `history <id> --suggest`.
	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if (a == "--limit" || a == "-limit" || a == "--audit-log" || a == "-audit-log" || a == "--since" || a == "-since") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	suggestOnly := fs.Bool("suggest", false, "show only suggestions for the session")
	noSuggest := fs.Bool("no-suggest", false, "leave the suggestions footer off")
	asJSON := fs.Bool("json", false, "print JSON")
	remote := fs.Bool("remote", false, "read the session from the control plane instead of this machine")
	limit := fs.Int("limit", 20, "how many sessions to list")
	logPath := fs.String("audit-log", "", "audit log to read (defaults to this machine's BAP audit log)")
	review := fs.Bool("review", false, "review every session on this machine and flag suspected BAP misses (no prompts; works without a terminal)")
	mine := fs.Bool("mine", false, "open your own history on the control plane; you sign in in the browser")
	since := fs.String("since", "", "with --review: only events newer than this age, for example 24h or 7d")
	if err := fs.Parse(flagArgs); err != nil {
		return fmt.Errorf("usage: bapedge history [<session-id>] [--suggest] [--no-suggest] [--json] [--remote] [--mine] [--limit N] [--review [--since 24h]]: %w", err)
	}
	if *mine {
		return openMyHistory(out)
	}
	if *review {
		return runHistoryReview(out, *logPath, *since, *asJSON)
	}
	if len(positional) > 1 {
		return fmt.Errorf("usage: bapedge history [<session-id>]")
	}
	path := *logPath
	if path == "" {
		path = audit.DefaultLogPath()
	}

	if len(positional) == 0 {
		if *remote {
			return fmt.Errorf("listing every session is for administrators, in the control plane dashboard; give a session id to fetch one of yours")
		}
		list, err := history.ListLocal(path, *limit)
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Fprintf(out, "No audit log at %s yet: nothing has been recorded on this machine.\n", path)
				return nil
			}
			return fmt.Errorf("could not read the audit log %s: %w", path, err)
		}
		if *asJSON {
			return json.NewEncoder(out).Encode(list)
		}
		history.RenderList(out, list)
		return nil
	}

	id := positional[0]
	var t *history.Timeline
	if !*remote {
		var err error
		t, err = history.BuildLocal(localSources(path), id, history.Options{ShowText: true})
		if err != nil {
			return err
		}
		if len(t.Entries) == 0 {
			t = nil
		}
	}
	if t == nil {
		creds, err := loadEnrolledCredentials()
		if err != nil {
			if *remote {
				return err
			}
			return fmt.Errorf("no record of session %q on this machine, and this machine is not enrolled with a control plane to ask", id)
		}
		t, err = fetchRemoteTimeline(creds, id)
		if err != nil {
			return err
		}
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"timeline": t, "suggestions": history.Suggest(t)})
	}
	if *suggestOnly {
		fmt.Fprintf(out, "Session %s: %d actions, %d blocked, %d held\n", t.SessionID, t.Summary.Actions, t.Summary.Prevented, t.Summary.Held)
		history.RenderSuggestions(out, history.Suggest(t))
		return nil
	}
	history.RenderTimeline(out, t, !*noSuggest)
	return nil
}

// openMyHistory sends the person to sign in. The workstation's credential is not used: it would let
// any program running as them read their history.
func openMyHistory(out io.Writer) error {
	creds, err := loadEnrolledCredentials()
	if err != nil {
		return err
	}
	address := strings.TrimRight(creds.ServerURL, "/") + "/my"
	if u, err := url.Parse(address); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("the control plane address %q is not a web address", creds.ServerURL)
	}
	fmt.Fprintf(out, "Sign in to see your history: %s\n", address)
	openBrowser(address)
	return nil
}

// openBrowser is replaceable in tests. Callers print the address, in case this fails.
var openBrowser = func(address string) {
	opener := map[string][]string{"windows": {"rundll32", "url.dll,FileProtocolHandler"}, "darwin": {"open"}}[runtime.GOOS]
	if opener == nil {
		opener = []string{"xdg-open"}
	}
	_ = exec.Command(opener[0], append(opener[1:], address)...).Start()
}

func localSources(auditLog string) history.LocalSources {
	return history.LocalSources{
		AuditLog: auditLog,
		ZSPDir:   authz.ResolveZSPDir(),
		SpoolDir: filepath.Join(state.Dir(), "hook-evidence"),
	}
}

func fetchRemoteTimeline(c *StoredCredentials, id string) (*history.Timeline, error) {
	status, raw, err := historyRemoteCall(c, "GET", "/api/v1/sessions/history?session_id="+url.QueryEscape(id), nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case 200:
	case 401:
		return nil, fmt.Errorf("the control plane rejected this machine's credential; run `bap login` to re-enroll")
	case 403, 404:
		return nil, fmt.Errorf("the control plane has no session %q that belongs to this machine", id)
	default:
		return nil, fmt.Errorf("control plane refused the request (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	var t history.Timeline
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("unreadable reply from the control plane: %w", err)
	}
	t.Origin = "control-plane"
	return &t, nil
}
