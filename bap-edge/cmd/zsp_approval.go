package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/passkey"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
)

// humanOnlyBAPCommand reports whether command invokes a BAP command that only a human operator may run.
func humanOnlyBAPCommand(command string) (string, bool) {
	return authz.HumanOnlyBAPCommand(command)
}

const approvalPromptTimeout = 120 * time.Second

var (
	authorizeActionsFlagRe   = regexp.MustCompile(`--actions[ =]+"?([^"\s]+)`)
	authorizeResourcesFlagRe = regexp.MustCompile(`--resources[ =]+"?([^"\s]+)`)
)

// denialBreaker is the per-refusal anti-spin state (BAP-936).
type denialBreaker struct {
	count int
	halt  bool
	stop  string
}

func newDenialBreaker(sessionID, key, what string) denialBreaker {
	n := authz.RecordDenial(authz.ResolveZSPDir(), sessionID, key)
	b := denialBreaker{count: n}
	if n >= authz.DenialHaltAfter {
		b.halt = true
		b.stop = authz.HaltReason(n, what)
	}
	return b
}

// wrap prepends the unmistakable STOP notice once the same refusal keeps repeating.
func (b denialBreaker) wrap(guidance string) string {
	if b.count >= authz.DenialWarnAfter {
		return authz.RepeatedDenialNotice(b.count) + guidance
	}
	return guidance
}

// repeatedAuthorizeResponse halts an agent that keeps re-submitting an authorize ask BAP has already refused
// repeatedly, instead of letting it spin. Reads the counter the CLI maintains; never increments it.
func repeatedAuthorizeResponse(sessionID, command string) (types.ExecResponse, bool) {
	if !strings.Contains(strings.ToLower(command), "zsp authorize") {
		return types.ExecResponse{}, false
	}
	am := authorizeActionsFlagRe.FindStringSubmatch(command)
	if am == nil {
		return types.ExecResponse{}, false
	}
	actions := strings.Split(am[1], ",")
	var resources []string
	if rm := authorizeResourcesFlagRe.FindStringSubmatch(command); rm != nil {
		resources = strings.Split(rm[1], ",")
	}
	n := authz.DenialCount(authz.ResolveZSPDir(), sessionID, authz.AuthorizeDenialKey(actions, resources))
	if n < authz.DenialHaltAfter {
		return types.ExecResponse{}, false
	}
	return types.ExecResponse{
		Allowed:    false,
		ExitCode:   1,
		Reason:     fmt.Sprintf("ZeroStandingPrivilegeViolation: this authorize request for %v was refused %d times; not submitting it again", actions, n),
		Suggestion: authz.RepeatedDenialNotice(n) + "A human must act: see `bapedge zsp approvals`.",
		Halt:       true,
		StopReason: authz.HaltReason(n, "authorize "+am[1]),
	}, true
}

// printHITLNextStep tells the agent (stderr of the refused authorize) and the developer exactly what happens next.
func printHITLNextStep(p *authz.PendingApproval, sessionID, actions, resources string) {
	if p == nil {
		fmt.Fprintf(os.Stderr, "  Human Operator:    Run out-of-band in your own terminal: bapedge zsp authorize --oob-approve --session-id %q --actions %q --resources %q\n", sessionID, actions, resources)
		return
	}
	fmt.Fprintf(os.Stderr, "  HITL REQUEST RAISED: %s (valid until %s)\n", p.ID, p.ExpiresAt.Local().Format("15:04:05"))
	fmt.Fprintf(os.Stderr, "  DEVELOPER, in your own terminal:\n")
	fmt.Fprintf(os.Stderr, "      bapedge zsp approvals            # review pending requests\n")
	how := "you will type a one-time code"
	if authz.RequiresPasskey(p.Actions, p.Resources) {
		how = "a page opens for your passkey"
	}
	fmt.Fprintf(os.Stderr, "      %s zsp approve %s   # approve (%s)\n", state.EdgeCommand(), p.ID, how)
	fmt.Fprintf(os.Stderr, "      bapedge zsp deny %s      # or deny\n", p.ID)
	fmt.Fprintf(os.Stderr, "  AGENT: stop and tell the developer the request id above, then retry your command once they approve. Do not run these commands yourself (they are blocked for agents).\n")
}

// raiseHITLRequest records a pending approval for an approve-tier refusal.
func raiseHITLRequest(sessionID, clientType, mission, goal string, actions, resources []string, maxUses int, ttl time.Duration, err error, requesting ...string) *authz.PendingApproval {
	requester := ""
	if len(requesting) > 0 {
		requester = requesting[0]
	}
	return recordHITLRequest(authz.PendingApproval{
		RequestingSessionID: requester,
		SessionID:           sessionID, ClientType: clientType, Mission: mission, Goal: goal,
		Actions: actions, Resources: resources, MaxUses: maxUses, TTLSeconds: int(ttl.Seconds()), Reason: err.Error(),
	})
}

// raiseShellHITLRequest is raiseHITLRequest for a shell command, which Approval Coach can learn from.
func raiseShellHITLRequest(command, workspace, shell, sessionID, clientType string, actions, resources []string, err error) *authz.PendingApproval {
	return recordHITLRequest(authz.PendingApproval{
		RequestingSessionID: sessionID,
		SessionID:           sessionID, ClientType: clientType, Mission: "TASK_EXECUTION", Goal: command,
		Command: command, Workspace: workspace, Shell: shell,
		Actions: actions, Resources: resources, MaxUses: 1, TTLSeconds: 300, Reason: err.Error(),
	})
}

func recordHITLRequest(request authz.PendingApproval) *authz.PendingApproval {
	p, rErr := authz.RaisePendingApproval(authz.ResolveZSPDir(), request)
	if rErr != nil {
		return nil
	}
	event := "approval_pending"
	if p.Status == "approved" { // answered from history while offline
		event = "approval_approved"
	}
	emitApprovalLifecycle(p, event)
	return p
}

// runZSPApprovals lists requests (human or agent may look; nothing is decided here).
func runZSPApprovals() error {
	list, err := authz.ListPendingApprovals(authz.ResolveZSPDir())
	if err != nil {
		return err
	}
	pending := 0
	for _, p := range list {
		if p.Status == "pending" && time.Now().Before(p.ExpiresAt) {
			pending++
			if p.RequestingSessionID != "" && p.RequestingSessionID != p.SessionID {
				fmt.Printf("    Linked requesting session: %s\n", p.RequestingSessionID)
			}
			fmt.Printf("%s  session=%s  actions=%v  resources=%v\n    goal: %s\n    why:  %s\n    expires %s\n",
				p.ID, p.SessionID, p.Actions, p.Resources, p.Goal, p.Reason, p.ExpiresAt.Local().Format("15:04:05"))
		}
	}
	if pending == 0 {
		fmt.Println("No pending approval requests.")
	}
	return nil
}

// runZSPDecide approves or denies a request. Human-only: refused inside the broker, and approval also
// needs a real terminal and a freshly generated one-time code.
func runZSPDecide(approve bool, args []string) error {
	return runZSPDecideReviewed(approve, args, bufio.NewReader(os.Stdin), nil)
}

func runZSPDecideReviewed(approve bool, args []string, reader *bufio.Reader, reviewed *authz.PendingApproval) error {
	if err := refuseAgentContext("approving or denying requests is a human-operator action and cannot run inside an agent session"); err != nil {
		return err
	}
	var forSession bool
	var sessionTTL time.Duration
	var err error
	askedForSession := slices.Contains(args, "--session")
	if approve {
		if args, forSession, sessionTTL, err = parseSessionFlags(args); err != nil {
			return err
		}
	}
	// A rule is for the agent that asked unless the person widens it (backlog B16).
	anyAgent := approve && slices.Contains(args, "--any-agent")
	if anyAgent {
		args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--any-agent" })
	}
	id, remember, ttl, err := parseDecideArgs(approve, args)
	if err != nil {
		return err
	}
	if anyAgent && !remember {
		return errors.New(approveUsage)
	}
	p, err := authz.GetPendingApproval(authz.ResolveZSPDir(), id)
	if err != nil {
		return err
	}
	if reviewed != nil {
		if err := p.CheckReviewed(*reviewed); err != nil {
			return err
		}
	}
	// Check the state before asking the human anything: an already-decided or expired request must
	// not produce a one-time-code prompt. DecidePendingApproval re-checks under the store lock.
	if err := p.CheckDecidable(); err != nil {
		return err
	}
	if approve && p.RequestingSessionID != "" && p.RequestingSessionID != p.SessionID {
		fmt.Fprintf(os.Stderr, "  This approval also authorizes linked requesting session: %q\n", p.RequestingSessionID)
	}
	goal := p.Goal
	if approve && forSession {
		scope, note, err := sessionNote(authz.ResolveZSPDir(), *p, sessionTTL)
		if err != nil {
			if askedForSession && !errors.Is(err, authz.ErrNotRememberable) {
				return err
			}
			// Silent only for the ordinary case: most commands have no session scope.
			if askedForSession || !errors.Is(err, authz.ErrNotRememberable) {
				fmt.Fprintf(os.Stderr, "\x1b[31m[BAP] No session approval (%v) — approving this request once instead.\x1b[0m\n", err)
			}
			forSession = false
		} else {
			fmt.Fprint(os.Stderr, note)
			goal += fmt.Sprintf("  [AND ALLOW %s for this session, %d hour(s)]", scope, int(sessionTTL.Hours()))
		}
	}
	if approve && !forSession {
		note, err := coachNote(authz.ResolveZSPDir(), *p, remember, ttl, anyAgent)
		if err != nil {
			return err
		}
		fmt.Fprint(os.Stderr, note)
		if remember {
			goal += fmt.Sprintf("  [AND REMEMBER this exact command for %d day(s)]", int(ttl.Hours()/24))
		}
	}
	// At passkey level the person approves on the control plane's page; no typed code is accepted.
	var record *passkey.Record
	actor := approvalActor()
	offlineNote := ""
	if approve && authz.RequiresPasskey(p.Actions, p.Resources) {
		scope := "once"
		if forSession {
			scope = "session"
		} else if remember {
			scope = "remember"
		}
		asked, err := passkeyRequestFor(*p, scope, time.Now())
		if err != nil {
			return err
		}
		rec, err := obtainApproval(context.Background(), asked)
		// Only a transport error or a 5xx: a refusal from the control plane stands.
		if errors.Is(err, errControlPlaneDown) {
			rec, offlineNote, err = obtainOfflineApproval(asked)
		}
		switch {
		case errors.Is(err, errApprovalDenied):
			approve, forSession, remember = false, false, false
		case err != nil:
			return fmt.Errorf("request %s was not approved: %w", id, err)
		default:
			record, actor = &rec, rec.Request.User
		}
	} else if approve && !humanApprovalChallengeWithReader(p.SessionID, p.Actions, p.Resources, goal, reader) {
		return fmt.Errorf("%w: interactive human approval challenge failed or no terminal is attached", authz.ErrHighRiskApprovalRequired)
	}
	var (
		req   *authz.PendingApproval
		grant *types.TaskGrant
	)
	if record != nil {
		req, grant, err = authz.DecidePendingApprovalReviewedWithRecord(authz.ResolveZSPDir(), id, *record, actor, *p)
	} else {
		req, grant, err = authz.DecidePendingApprovalReviewed(authz.ResolveZSPDir(), id, approve, actor, *p)
	}
	if err != nil {
		return err
	}
	if approve {
		emitApprovalLifecycle(req, "approval_approved")
	} else {
		emitApprovalLifecycle(req, "approval_denied")
	}
	if offlineNote != "" {
		recordOfflineApproval(*req, grant.GrantID, offlineNote)
	}
	if approve {
		fmt.Printf("[BAP ZERO-TRUST] Request %s APPROVED. Permit %s issued for session %s (%d uses, expires %s). Tell the agent to retry.\n",
			req.ID, grant.GrantID, req.SessionID, grant.MaxUses, grant.ExpiresAt.Local().Format("15:04:05"))
		if remember {
			if err := rememberApproval(authz.ResolveZSPDir(), *req, ttl, anyAgent); err != nil {
				return fmt.Errorf("request %s is approved for this once, but was not remembered: %w", req.ID, err)
			}
		}
		if forSession {
			if err := approveForSession(authz.ResolveZSPDir(), *req, sessionTTL); err != nil {
				return fmt.Errorf("request %s is approved for this once, but not for the session: %w", req.ID, err)
			}
		}
	} else {
		fmt.Printf("[BAP ZERO-TRUST] Request %s DENIED.\n", req.ID)
		if req.Command != "" {
			if n, err := authz.ForgetCommand(authz.ResolveZSPDir(), req.Command, req.Workspace); err != nil {
				return fmt.Errorf("denied, but a remembered rule could not be removed: %w", err)
			} else if n > 0 {
				fmt.Printf("[BAP COACH] Forgot the remembered rule for this command.\n")
			}
		}
	}
	return nil
}

// zspDenialConcept maps an authorize refusal to the ZSP concept recorded in the audit ledger.
func zspDenialConcept(err error) string {
	switch {
	case errors.Is(err, authz.ErrHighRiskApprovalRequired):
		return "HIGH_RISK_OOB_GATE"
	case errors.Is(err, authz.ErrActionDenied):
		return "ZSP_HARD_DENY"
	case errors.Is(err, authz.ErrWildcardNotPermitted):
		return "ZSP_WILDCARD_REJECTED"
	case errors.Is(err, authz.ErrMintCapExceeded):
		return "ZSP_MINT_CAP"
	case errors.Is(err, authz.ErrPermissionPolicyInvalid), errors.Is(err, authz.ErrSigningSecretMissing):
		return "ZSP_POLICY_ERROR"
	}
	return ""
}

// approvalCodeAlphabet avoids look-alike characters so a human can retype the code reliably.
const approvalCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func newApprovalCode() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = approvalCodeAlphabet[int(v)%len(approvalCodeAlphabet)]
	}
	return string(out)
}

// humanApprovalChallenge is the BAP-926 replacement for the old "--oob-approve flag / y/N" gate.
//
// A flag or a piped "y" proves nothing, so approval now requires a real interactive terminal on
// stdin AND stderr plus a freshly generated one-time code that the human must read from the
// terminal and retype. Piped input, redirected input and scripts cannot answer it without reading
// the terminal. It never runs inside an agent broker (callers enforce BAP_IN_BROKER).
//
// Limit: an agent able to allocate its own pseudo-terminal and read it back could still answer.
// The planned hardening (BAP-926 follow-up) moves approval to a separate channel with a
// human-held signing key; this challenge removes the trivially scriptable paths today.
func humanApprovalChallenge(sessionID string, actions, resources []string, goal string) bool {
	return humanApprovalChallengeWithReader(sessionID, actions, resources, goal, bufio.NewReader(os.Stdin))
}

func humanApprovalChallengeWithReader(sessionID string, actions, resources []string, goal string, reader *bufio.Reader) bool {
	if refuseAgentContext("approval challenge") != nil {
		return false
	}
	if !isTerminal(os.Stdin) || !isTerminal(os.Stderr) {
		return false
	}
	code := newApprovalCode()
	if code == "" {
		return false
	}
	fmt.Fprintf(os.Stderr, "\n[BAP HUMAN APPROVAL REQUIRED] Session %q is requesting elevated permissions.\n", sessionID)
	fmt.Fprintf(os.Stderr, "  Actions:   %q\n  Resources: %q\n  Goal:      %q\n", actions, resources, goal)
	fmt.Fprintf(os.Stderr, "To approve, type this one-time code exactly (anything else denies): %s\n> ", code)
	// The prompt can never spin forever: if nobody answers, it gives up and leaves the request pending.
	type readResult struct {
		line string
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		l, e := reader.ReadString('\n')
		ch <- readResult{l, e}
	}()
	var line string
	var err error
	select {
	case r := <-ch:
		line, err = r.line, r.err
	case <-time.After(approvalPromptTimeout):
		fmt.Fprintln(os.Stderr, "\n[BAP] Approval prompt timed out; nothing was approved and the request stays pending.")
		return false
	}
	if err != nil && line == "" {
		return false
	}
	got := strings.ToUpper(strings.TrimSpace(line))
	return subtle.ConstantTimeCompare([]byte(got), []byte(code)) == 1
}
