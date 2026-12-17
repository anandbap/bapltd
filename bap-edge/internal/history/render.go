package history

import (
	"fmt"
	"io"
	"strings"
	"time"
)

func hhmmss(ts string) string {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.Local().Format("15:04:05")
	}
	return ts
}

func mark(e Entry) string {
	switch e.Outcome {
	case OutcomePrevented:
		return "BLOCKED "
	case OutcomePending:
		return "HELD    "
	case OutcomeAuditOnly:
		return "FLAGGED "
	case OutcomeObserved:
		return "        "
	}
	if e.BAP == BAPApproved {
		return "APPROVED"
	}
	return "allowed "
}

// RenderTimeline prints one session, oldest first.
func RenderTimeline(w io.Writer, t *Timeline, showSuggestions bool) {
	s := t.Summary
	fmt.Fprintf(w, "Session %s", t.SessionID)
	if t.Source != "" {
		fmt.Fprintf(w, "  (%s)", t.Source)
	}
	fmt.Fprintf(w, "\n  %s -> %s   source: %s\n", hhmmss(t.Started), hhmmss(t.Ended), orDash(t.Origin))
	fmt.Fprintf(w, "  %d actions: %d allowed, %d blocked, %d held, %d flagged in audit mode; %d approved (%d by you, %d by session approval, %d by remembered rule); %d danger-zone; %d failed\n",
		s.Actions, s.Allowed, s.Prevented, s.Held, s.AuditOnly, s.Approved, s.ApprovedByHuman, s.ApprovedBySess, s.ApprovedByRule, s.DangerZone, s.Failed)
	fmt.Fprintf(w, "  policy wanted: %d allow, %d need approval, %d deny   |   %d prompt(s), %d repl(ies)   |   BAP stepped in %d time(s)\n\n",
		s.PolicyAllow, s.PolicyApproval, s.PolicyDeny, s.Prompts, s.Responses, s.SteppedInCount)
	for _, e := range t.Entries {
		if e.Kind == "internal" {
			continue
		}
		fmt.Fprintf(w, "%4d  %s  %s  %-9s %s\n", e.Seq, hhmmss(e.Time), mark(e), e.Layer, e.Attempted)
		switch e.Kind {
		case "prompt", "response":
			if e.Text != "" {
				fmt.Fprintf(w, "                                      %s\n", clip(e.Text, 200))
			} else if !e.Captured {
				fmt.Fprintf(w, "                                      (text not captured)\n")
			}
			continue
		}
		var parts []string
		if e.PolicyDecision != "" {
			d := "policy: " + e.PolicyDecision
			if e.PolicyDerived {
				d += " (inferred)"
			}
			parts = append(parts, d)
		}
		if e.Approval != "" {
			parts = append(parts, "approved by "+strings.ReplaceAll(e.Approval, "_", " "))
		}
		if e.GrantID != "" {
			parts = append(parts, "grant "+e.GrantID)
		}
		if e.Danger {
			parts = append(parts, "DANGER ZONE")
		}
		if e.Failed {
			parts = append(parts, fmt.Sprintf("failed (exit %d)", e.ExitCode))
		}
		if len(parts) > 0 {
			fmt.Fprintf(w, "                                      %s\n", strings.Join(parts, " | "))
		}
		if e.Reason != "" && e.Outcome != OutcomeAllowed {
			fmt.Fprintf(w, "                                      why: %s\n", e.Reason)
		}
	}
	if len(t.Gaps) > 0 {
		fmt.Fprintln(w, "\nWhat this record cannot tell you:")
		for _, g := range t.Gaps {
			fmt.Fprintf(w, "  - %s\n", g)
		}
	}
	if showSuggestions {
		RenderSuggestions(w, Suggest(t))
	}
}

// RenderSuggestions prints advice. Nothing here changes policy.
func RenderSuggestions(w io.Writer, sug []Suggestion) {
	if len(sug) == 0 {
		fmt.Fprintln(w, "\nSuggestions: none. Nothing in this session stood out.")
		return
	}
	fmt.Fprintln(w, "\nSuggestions (advice only; nothing is changed):")
	for i, s := range sug {
		tag := "tip"
		if s.Level == "attention" {
			tag = "look"
		}
		fmt.Fprintf(w, "  %d. [%s] %s\n     %s\n", i+1, tag, s.Title, s.Why)
		if s.Command != "" {
			fmt.Fprintf(w, "     %s\n", s.Command)
		}
	}
}

// RenderList prints the session list.
func RenderList(w io.Writer, list []SessionSummary) {
	if len(list) == 0 {
		fmt.Fprintln(w, "No sessions found in the audit log.")
		return
	}
	fmt.Fprintf(w, "%-38s %-12s %-19s %5s %5s %5s %5s %5s\n", "SESSION", "AGENT", "LAST ACTIVITY", "ALLOW", "BLOCK", "HELD", "APPR", "DNGR")
	for _, s := range list {
		last := s.Last
		if t, err := time.Parse(time.RFC3339Nano, s.Last); err == nil {
			last = t.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(w, "%-38s %-12s %-19s %5d %5d %5d %5d %5d\n", clip(s.SessionID, 38), clip(s.Source, 12), last,
			s.Summary.Allowed, s.Summary.Prevented, s.Summary.Held, s.Summary.Approved, s.Summary.DangerZone)
	}
	fmt.Fprintln(w, "\nShow one: bapedge history <session-id>   (a unique prefix is enough)")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
