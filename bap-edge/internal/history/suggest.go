package history

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"bap-edge/internal/authz"
)

// Suggestion is advice about cutting friction. It never changes anything: Command, when set, is
// something the person may choose to run themselves.
type Suggestion struct {
	Kind    string `json:"kind"`  // session_approval | remembered_rule | relative_path | repeated_denial | danger_zone | audit_mode | pending | coverage
	Level   string `json:"level"` // tip | attention
	Title   string `json:"title"`
	Why     string `json:"why"`
	Command string `json:"command,omitempty"`
	Count   int    `json:"count,omitempty"`
}

var (
	absPath   = regexp.MustCompile(`(?:^|[\s"'=])(?:[A-Za-z]:[\\/]|/(?:Users|home|tmp|var|etc|opt|usr|mnt|c)/)`)
	cdChain   = regexp.MustCompile(`^\s*(?:cd|Set-Location|pushd)\s+(\S+)\s*(?:&&|;)\s*(.+)$`)
	pathWords = []string{"escapes", "outside the workspace", "outside workspace", "absolute path", "relative path", "not inside", "workspace boundary"}
)

func hasPathReason(reason string) bool {
	r := strings.ToLower(reason)
	for _, w := range pathWords {
		if strings.Contains(r, w) {
			return true
		}
	}
	return false
}

// shapeOf groups commands that differ only in details a person would approve together.
func shapeOf(cmd string) string {
	if scope, err := authz.SessionScope(cmd); err == nil {
		return scope
	}
	f := strings.Fields(cmd)
	if len(f) > 3 {
		f = f[:3]
	}
	return strings.Join(f, " ")
}

// Suggest analyses a timeline. Suggestions are ordered most important first.
func Suggest(t *Timeline) []Suggestion {
	var out []Suggestion

	// 1. Repeated human approvals of the same kind of command.
	type bucket struct {
		n  int
		ex string
	}
	humanApproved := map[string]*bucket{}
	for _, e := range t.Entries {
		if e.Kind == "action" && e.BAP == BAPApproved && e.Approval == "human" {
			k := shapeOf(e.Command)
			b := humanApproved[k]
			if b == nil {
				b = &bucket{ex: e.Command}
				humanApproved[k] = b
			}
			b.n++
		}
	}
	keys := make([]string, 0, len(humanApproved))
	for k := range humanApproved {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := humanApproved[k]
		if b.n < 2 {
			continue
		}
		if scope, err := authz.SessionScope(b.ex); err == nil {
			out = append(out, Suggestion{
				Kind: "session_approval", Level: "tip", Count: b.n,
				Title:   fmt.Sprintf("%d separate approvals for %q", b.n, scope),
				Why:     "A session approval covers the same kind of command for this session only (default 4h, revocable) and still needs your terminal and one-time code. Approve it once instead of every time.",
				Command: "bapedge zsp approve <request-id> --session",
			})
			continue
		}
		out = append(out, Suggestion{
			Kind: "remembered_rule", Level: "tip", Count: b.n,
			Title:   fmt.Sprintf("%d separate approvals for %q", b.n, k),
			Why:     "This command has no session scope (it is not a plain go test or go vet). If it is routine and safe, a remembered rule lets you approve this exact command once for a limited time.",
			Command: "bapedge zsp approve <request-id> --remember",
		})
	}

	// 2. Relative-vs-absolute path trouble.
	pathHits, example := 0, ""
	for _, e := range t.Entries {
		if e.Kind != "action" && e.Kind != "danger" {
			continue
		}
		trouble := e.Outcome == OutcomePrevented || e.Outcome == OutcomePending || e.Failed
		if !trouble {
			continue
		}
		if hasPathReason(e.Reason) || absPath.MatchString(e.Command) || cdChain.MatchString(e.Command) {
			pathHits++
			if example == "" {
				example = e.Command
			}
		}
	}
	if pathHits > 0 {
		why := "Commands that use absolute paths, or `cd` into a folder first, are checked as a whole and often need approval or fail. Plain commands with a relative folder flag (`go -C bap-edge test ./...`) stay inside the workspace, need no pipes, and can be covered by one session approval."
		if m := cdChain.FindStringSubmatch(example); m != nil {
			why += fmt.Sprintf(" For example %q could be written without the cd.", clip(example, 80))
		}
		out = append(out, Suggestion{Kind: "relative_path", Level: "tip", Count: pathHits,
			Title: fmt.Sprintf("%d command(s) were held, refused or failed over paths", pathHits), Why: why})
	}

	// 3. The same thing refused again and again.
	denied := map[string]int{}
	deniedEx := map[string]Entry{}
	for _, e := range t.Entries {
		if e.Kind == "action" && e.Outcome == OutcomePrevented {
			k := shapeOf(e.Command) + " | " + clip(e.Reason, 60)
			denied[k]++
			deniedEx[k] = e
		}
	}
	dk := make([]string, 0, len(denied))
	for k, n := range denied {
		if n >= 3 {
			dk = append(dk, k)
		}
	}
	sort.Strings(dk)
	for _, k := range dk {
		e := deniedEx[k]
		out = append(out, Suggestion{Kind: "repeated_denial", Level: "attention", Count: denied[k],
			Title:   fmt.Sprintf("%q was refused %d times", clip(e.Attempted, 70), denied[k]),
			Why:     "The agent keeps retrying something policy refuses (" + clip(e.Reason, 120) + "). Tell it to stop or to use another approach. If it is genuinely needed and safe, ask your administrator with `bap recommend`; policy is not changed from here.",
			Command: "bap recommend"})
	}

	// 4. Danger zone.
	if t.Summary.DangerZone > 0 {
		out = append(out, Suggestion{Kind: "danger_zone", Level: "attention", Count: t.Summary.DangerZone,
			Title: fmt.Sprintf("%d danger-zone event(s) in this session", t.Summary.DangerZone),
			Why:   "Something asked to loosen enforcement (the developer override, audit mode, or disabling hooks). These need a signed, short-lived grant from your control plane; without one they were refused. Review that they were intended."})
	}

	// 5. Audit mode.
	if t.Summary.AuditOnly > 0 {
		out = append(out, Suggestion{Kind: "audit_mode", Level: "attention", Count: t.Summary.AuditOnly,
			Title: fmt.Sprintf("%d action(s) ran that policy would have refused", t.Summary.AuditOnly),
			Why:   "This session ran in audit mode: nothing was blocked, but these were flagged. Review them before relying on audit mode, since enforce mode would have stopped them."})
	}

	// 6. Requests still waiting.
	waiting := 0
	for _, e := range t.Entries {
		if e.Kind == "approval" && e.Outcome == OutcomePending && !decidedLater(t, e) {
			waiting++
		}
	}
	if waiting > 0 {
		out = append(out, Suggestion{Kind: "pending", Level: "attention", Count: waiting,
			Title:   fmt.Sprintf("%d approval request(s) were never answered", waiting),
			Why:     "The agent was waiting on you. Review them in your own terminal.",
			Command: "bapedge zsp inbox"})
	}

	// 7. Coverage.
	for _, g := range t.Gaps {
		if strings.Contains(g, "only the hook layer") {
			out = append(out, Suggestion{Kind: "coverage", Level: "tip", Title: "Only the hook layer reported", Why: g})
		}
	}
	return out
}

func decidedLater(t *Timeline, req Entry) bool {
	for _, e := range t.Entries {
		if e.Kind == "approval" && e.EventID == req.EventID+"-decision" {
			return true
		}
	}
	return false
}
