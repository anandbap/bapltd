package cmd

import (
	"errors"
	"fmt"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/pkg/types"
)

// Approval Coach on the command line: what BAP shows when a request is approved, and
// `bapedge zsp coach` to see and forget what it has been asked to remember.

func parseDecideArgs(approve bool, args []string) (id string, remember bool, ttl time.Duration, err error) {
	verb := map[bool]string{true: "approve", false: "deny"}[approve]
	usage := fmt.Errorf("usage: bapedge zsp %s <request-id>", verb)
	if approve {
		usage = errors.New("usage: bapedge zsp approve <request-id> [--remember [--days 1-30]]")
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
func coachNote(zspDir string, p authz.PendingApproval, remember bool, ttl time.Duration) (string, error) {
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
		fmt.Fprintf(&b, "  Tip: add --remember to stop being asked: bapedge zsp approve %s --remember\n", p.ID)
	}
	return b.String(), nil
}

func rememberApproval(zspDir string, p authz.PendingApproval, ttl time.Duration) error {
	by := "developer"
	if u, err := user.Current(); err == nil && u.Username != "" {
		by = u.Username
	}
	rule, err := authz.RememberApproved(zspDir, p, ttl, by)
	if err != nil {
		return err
	}
	recordZSPAuditEvent(p.SessionID, p.ClientType, p.Actions, rule.Actions, false, "", p.GrantID, "allow",
		"Developer asked BAP to remember this command ("+rule.ID+")", "ZSP_RULE_REMEMBERED")
	fmt.Printf("[BAP COACH] Remembered as %s until %s. Forget it with: bapedge zsp coach forget %s\n",
		rule.ID, rule.ExpiresAt.Local().Format("2006-01-02 15:04"), rule.ID)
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
			} else if authz.MatchRememberedRule(dir, r.Command, r.Workspace, r.Shell) == nil {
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
