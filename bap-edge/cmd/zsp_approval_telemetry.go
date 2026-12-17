package cmd

import (
	"flag"
	"fmt"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strings"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
)

// emitApprovalLifecycle reports a human-approval request state change to the audit trail so the
// control plane can show it. It is visibility only: the decision stays local, out of band, and gated
// by a terminal one-time code. Events use decision "observed" so they never inflate allow/deny counts.
// state is one of: approval_pending, approval_approved, approval_denied.
func emitApprovalLifecycle(p *authz.PendingApproval, state string) {
	if p == nil || os.Getenv("BAP_OFFLINE") == "1" || os.Getenv("BAP_TEST_MODE") == "1" {
		return
	}
	// Never write to the real state directory or reach the network from `go test`.
	if flag.Lookup("test.v") != nil {
		return
	}
	serverURL := strings.TrimRight(config.ResolveEndpoints().ControlPlaneURL, "/")
	if serverURL == "" {
		serverURL = strings.TrimRight(config.DefaultControlPlaneURL, "/")
	}
	entry := audit.AuditEntry{
		EventID:        "approval-" + p.ID + "-" + state,
		ReportingLayer: "broker",
		SessionID:      p.SessionID,
		Timestamp:      time.Now().UTC(),
		Source:         "zsp-approval",
		ClientPID:      os.Getpid(),
		Executable:     "zsp_approval",
		FullCommand: fmt.Sprintf("%s actions=%s resources=%s goal=%s", p.ID,
			strings.Join(p.Actions, ","), strings.Join(p.Resources, ","), p.Goal),
		Decision: "observed",
		Reason:   approvalReason(state, approvalActor(), p.ID),
	}
	if state == "approval_approved" {
		entry.Approval = "human"
	}
	entry.UserID, entry.UserEmail, entry.SPIFFEID = resolveLocalIdentity()
	logPath := audit.DefaultLogPath()
	_ = audit.Log(&entry, logPath)
	_, _, _ = audit.Transmit(entry, serverURL, logPath)
}

// unknownApprover is recorded when no username can be found. It is deliberate and greppable: an
// approval with no name must say so rather than be blank.
const unknownApprover = "user-unknown"

// approvalActor names the person at the keyboard. The enrolled email is recorded separately on the
// same ledger row (UserEmail), so this is the operating-system username.
func approvalActor() string {
	return resolveApprover(os.Getenv, user.Current, os.UserHomeDir)
}

// resolveApprover finds a username on any OS, in this order:
//  1. environment: SUDO_USER (the person behind an elevated shell), USER, USERNAME, LOGNAME
//  2. the operating-system account (os/user)
//  3. the last element of the home directory
//  4. "user-unknown"
//
// Environment variables can be set by any process, so the enrolled identity on the row is the
// stronger evidence; this value says who the machine believes was typing.
func resolveApprover(env func(string) string, current func() (*user.User, error), home func() (string, error)) string {
	for _, k := range []string{"SUDO_USER", "USER", "USERNAME", "LOGNAME"} {
		if n := cleanApprover(env(k)); n != "" {
			return n
		}
	}
	if current != nil {
		if u, err := current(); err == nil && u != nil {
			if n := cleanApprover(u.Username); n != "" {
				return n
			}
		}
	}
	if home != nil {
		if h, err := home(); err == nil {
			if n := cleanApprover(path.Base(strings.ReplaceAll(strings.TrimRight(h, `/\`), `\`, "/"))); n != "" {
				return n
			}
		}
	}
	return unknownApprover
}

// cleanApprover trims the name and makes it safe inside a "by=" field (no spaces); a lone path
// separator or dot is not a name.
func cleanApprover(s string) string {
	s = strings.Join(strings.Fields(s), "_")
	if s == "" || s == "." || s == string(filepath.Separator) || s == "/" || s == `\` {
		return ""
	}
	return s
}

// approvalReason is the ledger text for a manual approval decision. "approval_pending" has no
// decider yet. The review reads by=, method= and req= back out of it.
func approvalReason(state, actor, requestID string) string {
	if state == "approval_pending" {
		return state + " req=" + requestID
	}
	return fmt.Sprintf("%s by=%s method=human_interactive_oob req=%s", state, actor, requestID)
}

// autoApproveReason is the ledger text for opening or closing an auto-approve window.
func autoApproveReason(on bool, actor string, window time.Duration, until time.Time) string {
	if !on {
		return fmt.Sprintf("auto_approve_off by=%s", actor)
	}
	return fmt.Sprintf("auto_approve_on by=%s duration=%s until=%s", actor, window, until.UTC().Format(time.RFC3339))
}

// emitAutoApproveWindow writes the opening or closing of an auto-approve window to the ledger. While
// a window is open nobody is asked, so every action it covers is attributable only through this event.
func emitAutoApproveWindow(on bool, actor string, window time.Duration, until time.Time) {
	if os.Getenv("BAP_OFFLINE") == "1" || os.Getenv("BAP_TEST_MODE") == "1" || flag.Lookup("test.v") != nil {
		return
	}
	state := "auto_approve_off"
	if on {
		state = "auto_approve_on"
	}
	entry := audit.AuditEntry{
		EventID:        fmt.Sprintf("autoapprove-%s-%d", state, time.Now().UnixNano()),
		ReportingLayer: "broker",
		SessionID:      "",
		Timestamp:      time.Now().UTC(),
		Source:         "zsp-autoapprove",
		ClientPID:      os.Getpid(),
		Executable:     "zsp_autoapprove",
		FullCommand:    "bapedge zsp autoapprove " + map[bool]string{true: "on", false: "off"}[on],
		Decision:       "observed",
		Reason:         autoApproveReason(on, actor, window, until),
	}
	entry.UserID, entry.UserEmail, entry.SPIFFEID = resolveLocalIdentity()
	logPath := audit.DefaultLogPath()
	_ = audit.Log(&entry, logPath)
	serverURL := strings.TrimRight(config.ResolveEndpoints().ControlPlaneURL, "/")
	if serverURL == "" {
		serverURL = strings.TrimRight(config.DefaultControlPlaneURL, "/")
	}
	_, _, _ = audit.Transmit(entry, serverURL, logPath)
}
