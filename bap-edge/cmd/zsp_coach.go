package cmd

import (
	"errors"
	"fmt"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
)

// Approval Coach on the command line: what BAP shows when a request is approved, and
// `bapedge zsp coach` to see and forget what it has been asked to remember.

const approveUsage = "usage: bapedge zsp approve <request-id> [--once | --session] [--hours 1-12] | --remember [--days 1-30] [--any-agent]"

// parseSessionFlags takes --once, --session and --hours out of the arguments of `zsp approve`. Approval
// covers the session unless --once or --remember says otherwise; only go test and go vet have a session
// scope, so everything else is still approved one request at a time.
func parseSessionFlags(args []string) (rest []string, session bool, ttl time.Duration, err error) {
	ttl = authz.DefaultSessionRuleTTL
	hoursGiven, remember, once := false, false, false
	for i := 0; i < len(args); i++ {
		switch arg := strings.TrimSpace(args[i]); {
		case arg == "--session":
			session = true
		case arg == "--once":
			once = true
		case arg == "--hours" && i+1 < len(args):
			i++
			n, convErr := strconv.Atoi(args[i])
			if convErr != nil || n < 1 || time.Duration(n)*time.Hour > authz.MaxSessionRuleTTL {
				return nil, false, 0, errors.New(approveUsage)
			}
			ttl, hoursGiven = time.Duration(n)*time.Hour, true
		default:
			remember = remember || arg == "--remember"
			rest = append(rest, args[i])
		}
	}
	if (hoursGiven && (once || remember)) || (session && (remember || once)) {
		return nil, false, 0, errors.New(approveUsage)
	}
	session = !once && !remember
	return rest, session, ttl, nil
}

func parseDecideArgs(approve bool, args []string) (id string, remember bool, ttl time.Duration, err error) {
	verb := map[bool]string{true: "approve", false: "deny"}[approve]
	usage := fmt.Errorf("usage: bapedge zsp %s <request-id>", verb)
	if approve {
		usage = errors.New(approveUsage)
	}
	ttl = authz.DefaultRememberTTL
	daysGiven := false
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		switch {
		case approve && arg == "--remember":
			remember = true
		case approve && arg == "--days" && i+1 < len(args):
			i++
			n, convErr := strconv.Atoi(args[i])
			if convErr != nil || n < 1 || time.Duration(n)*24*time.Hour > authz.MaxRememberTTL {
				return "", false, 0, usage
			}
			ttl, daysGiven = time.Duration(n)*24*time.Hour, true
		case id == "" && arg != "" && !strings.HasPrefix(arg, "-"):
			id = arg
		default:
			return "", false, 0, usage
		}
	}
	if id == "" || (daysGiven && !remember) {
		return "", false, 0, usage
	}
	return id, remember, ttl, nil
}

// coachNote is what the developer sees before deciding. With remember, a request that can never be
// remembered is an error, raised before anything is approved.
func coachNote(zspDir string, p authz.PendingApproval, remember bool, ttl time.Duration, anyAgent ...bool) (string, error) {
	if p.Command == "" {
		if remember {
			return "", fmt.Errorf("%w: only a shell command can be remembered. Approve it without --remember", authz.ErrNotRememberable)
		}
		return "", nil
	}
	approved, denied := authz.ApprovalHistory(zspDir, p.Command, p.Workspace)
	var b strings.Builder
	fmt.Fprintf(&b, "\n[BAP COACH] You have approved this exact command %d time(s) and denied it %d time(s).\n", approved, denied)
	files, err := authz.CheckRememberable(zspDir, p)
	switch {
	case err != nil && remember:
		return "", fmt.Errorf("%w. Approve it without --remember", err)
	case err != nil:
		fmt.Fprintf(&b, "  %v\n", err)
	case remember:
		fmt.Fprintf(&b, "  BAP will permit it again without asking for %d day(s) in %s.\n", int(ttl.Hours()/24), p.Workspace)
		if slices.Contains(anyAgent, true) {
			fmt.Fprintln(&b, "  For ANY agent that runs it there.")
		} else {
			fmt.Fprintf(&b, "  For %s only. Add --any-agent to include other agents.\n", p.ClientType)
		}
		if len(files) == 0 {
			fmt.Fprintln(&b, "  No file is pinned: the rule trusts the command text, whatever the code it runs contains by then.")
		} else {
			names := make([]string, 0, len(files))
			for name := range files {
				names = append(names, name)
			}
			sort.Strings(names)
			fmt.Fprintf(&b, "  Pinned: %s (if it changes, you are asked again; files it imports are not pinned).\n", strings.Join(names, ", "))
		}
	case denied == 0 && approved+1 >= authz.CoachSuggestAfter:
		fmt.Fprintf(&b, "  Tip: add --remember to stop being asked: %s zsp approve %s --remember\n", state.EdgeCommand(), p.ID)
	}
	return b.String(), nil
}

func rememberApproval(zspDir string, p authz.PendingApproval, ttl time.Duration, anyAgent ...bool) error {
	by := "developer"
	if u, err := user.Current(); err == nil && u.Username != "" {
		by = u.Username
	}
	rule, err := authz.RememberApproved(zspDir, p, ttl, by, anyAgent...)
	if err != nil {
		return err
	}
	recordZSPAuditEvent(p.SessionID, p.ClientType, p.Actions, rule.Actions, false, "", p.GrantID, "allow",
		"Developer asked BAP to remember this command ("+rule.ID+")", "ZSP_RULE_REMEMBERED")
	fmt.Printf("[BAP COACH] Remembered as %s until %s. Forget it with: bapedge zsp coach forget %s\n",
		rule.ID, rule.ExpiresAt.Local().Format("2006-01-02 15:04"), rule.ID)
	return nil
}

// sessionNote is what the developer sees before deciding on `approve --session`. A request that can
// only be approved once is an error, raised before anything is approved.
func sessionNote(zspDir string, p authz.PendingApproval, ttl time.Duration) (scope, note string, err error) {
	scope, err = authz.CheckSessionApprovable(zspDir, p)
	if err != nil {
		return "", "", err
	}
	if file, ok := authz.SessionApprovableFile(p); ok {
		return scope, fmt.Sprintf("\n[BAP] Approving for this session will let session %s edit %s, for %d hour(s), in %s.\n"+
			"  Later changes to that file are not asked about again: you are approving the file, not one change.\n"+
			"  Use --once for one change.\n",
			p.SessionID, file, int(ttl.Hours()), p.Workspace), nil
	}
	if tool, ok := authz.SessionApprovableTool(p); ok {
		return scope, fmt.Sprintf("\n[BAP] Approving for this session will let session %s call %s with any arguments, for %d hour(s), in %s.\n"+
			"  BAP checks this tool's name, not what it does: a connector that runs commands or sends messages can do so\n"+
			"  without asking again, and commands a person normally runs are not handed over. Use --once for one call.\n",
			p.SessionID, tool, int(ttl.Hours()), p.Workspace), nil
	}
	return scope, fmt.Sprintf("\n[BAP] Approving for this session will let session %s run without asking:\n"+
		"    %s   (for %d hour(s), in %s)\n"+
		"  It runs the code in that folder as it is at the time, including code the agent writes later.\n"+
		"  Other commands, other sessions, and push, delete or network access still ask.\n",
		p.SessionID, scope, int(ttl.Hours()), p.Workspace), nil
}

func approveForSession(zspDir string, p authz.PendingApproval, ttl time.Duration) error {
	by := "developer"
	if u, err := user.Current(); err == nil && u.Username != "" {
		by = u.Username
	}
	rule, err := authz.ApproveForSession(zspDir, p, ttl, by)
	if err != nil {
		return err
	}
	recordZSPAuditEvent(p.SessionID, p.ClientType, p.Actions, rule.Actions, false, "", p.GrantID, "allow",
		"Developer approved "+rule.Scope+" for this session ("+rule.ID+")", "ZSP_SESSION_RULE_CREATED")
	fmt.Printf("[BAP] Approved for this session as %s: %s, until %s. End it early with: bapedge zsp coach forget %s\n",
		rule.ID, rule.Scope, rule.ExpiresAt.Local().Format("2006-01-02 15:04"), rule.ID)
	return nil
}

// recordRememberedUse puts a permit that came from a rule into the audit ledger.
func recordRememberedUse(sessionID, clientType string, grant *types.TaskGrant) {
	if grant == nil || grant.RuleID == "" {
		return
	}
	recordZSPAuditEvent(sessionID, clientType, grant.RequestedActions, grant.AllowedActions, false, "", grant.GrantID, "allow",
		"Permitted by remembered rule "+grant.RuleID, "ZSP_REMEMBERED_RULE_GRANT")
}

// runZSPCoach implements `bapedge zsp coach [list] | forget <rule-id>|--all`. Forgetting only
// tightens, so it needs no challenge. Rules are created only by `zsp approve --remember`.
func runZSPCoach(args []string) error {
	dir := authz.ResolveZSPDir()
	sub := "list"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch {
	case sub == "list":
		rules, err := authz.ListRememberedRules(dir)
		if err != nil {
			return err
		}
		if len(rules) == 0 {
			fmt.Println("No remembered commands.")
		}
		known := map[string]bool{}
		for _, r := range rules {
			state := "until " + r.ExpiresAt.Local().Format("2006-01-02 15:04")
			if !time.Now().Before(r.ExpiresAt) {
				state = "EXPIRED"
			}
			if r.Session != "" {
				fmt.Printf("%s  %s\n    %s (%s), session %s only, in %s\n    approved by %s (request %s)\n", r.ID, state, r.Scope, r.Shell, r.Session, r.Workspace, r.CreatedBy, r.RequestID)
				continue
			}
			if time.Now().Before(r.ExpiresAt) && authz.MatchRememberedRule(dir, r.Command, r.Workspace, r.Shell) == nil {
				state = "PAUSED: a file it depends on changed, so you will be asked again"
			}
			known[r.Command] = true
			fmt.Printf("%s  %s\n    %q (%s) in %s\n    approved by %s (request %s)\n", r.ID, state, r.Command, r.Shell, r.Workspace, r.CreatedBy, r.RequestID)
		}
		return printCoachCandidates(dir, known)
	case sub == "forget" && len(args) == 2 && args[1] == "--all":
		rules, err := authz.ListRememberedRules(dir)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if err := authz.ForgetRememberedRule(dir, r.ID); err != nil {
				return err
			}
		}
		fmt.Printf("Forgot %d rule(s).\n", len(rules))
		return nil
	case sub == "forget" && len(args) == 2:
		if err := authz.ForgetRememberedRule(dir, args[1]); err != nil {
			return err
		}
		fmt.Printf("Forgot %s.\n", args[1])
		return nil
	}
	return errors.New("usage: bapedge zsp coach [list] | forget <rule-id> | forget --all")
}

// printCoachCandidates lists commands approved often enough to be worth remembering.
func printCoachCandidates(dir string, known map[string]bool) error {
	list, err := authz.ListPendingApprovals(dir)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, p := range list {
		key := p.Command + "\x00" + p.Workspace
		if p.Command == "" || p.Status != "approved" || known[p.Command] || seen[key] {
			continue
		}
		seen[key] = true
		approved, denied := authz.ApprovalHistory(dir, p.Command, p.Workspace)
		if approved < authz.CoachSuggestAfter || denied > 0 {
			continue
		}
		if _, err := authz.CheckRememberable(dir, p); err != nil {
			continue
		}
		fmt.Printf("Suggestion: you approved %q %d times. Next time use --remember.\n", p.Command, approved)
	}
	return nil
}
