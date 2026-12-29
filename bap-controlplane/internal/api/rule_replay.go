package api

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/sessionhistory"

	"github.com/cedar-policy/cedar-go"
)

// Rule replay: who a draft policy would have affected. History says what really ran, so only the
// forbid rules are replayed against it. Permits are not: the server holds a few of the facts the edge
// judges on, and would refuse commands that did run.

const (
	replayEventLimit = 20000
	replayRowLimit   = 50
	notRecorded      = "not recorded"
)

type replayDay struct {
	Day  string `json:"day"`
	Runs int    `json:"runs"`
}

type replayRow struct {
	Who     string `json:"who"`
	Runs    int    `json:"runs"`
	Command string `json:"command"`
	Change  string `json:"change"` // denied | allowed
}

type replaySummary struct {
	Since              string      `json:"since"`
	EventsRead         int         `json:"events_read"`
	Truncated          bool        `json:"truncated"`
	CommandsReplayed   int         `json:"commands_replayed"`
	People             int         `json:"people"`
	NewlyDenied        int         `json:"newly_denied"`
	NewlyAllowed       int         `json:"newly_allowed"`
	Days               []replayDay `json:"days"`
	Rows               []replayRow `json:"rows"`
	MoreRows           int         `json:"more_rows"`
	Unreplayable       []string    `json:"unreplayable"`
	PermitsChanged     bool        `json:"permits_changed"`
	WorkstationsBehind int         `json:"workstations_behind"`
}

type replayAction struct {
	who      string
	at       time.Time
	ran      bool // false: it was blocked
	scenario policy.Scenario
}

func isCommandEvent(e audit.Event) bool {
	switch e.Executable {
	case "user_prompt", "agent_response", "zsp_approval", "zsp_autoapprove", "bapcontrolplane":
		return false
	}
	return e.SessionID != "" && e.ReportingLayer != "gateway" && !strings.HasPrefix(e.Source, "controlplane-") &&
		!sessionhistory.IsFixtureSession(e.SessionID) && !isConversationEvent(e)
}

// programName names a program as the edge's rules see it: no folder, no Windows extension.
func programName(exe string) string {
	name := strings.ToLower(strings.Trim(exe, "\"'"))
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

// replayActions turns events into distinct actions, counted the way session totals count them.
func replayActions(events []audit.Event, since time.Time) []replayAction {
	bySession := map[string][]audit.Event{}
	var order []string
	for _, e := range events {
		if !isCommandEvent(e) || parseEventTime(e.Timestamp).Before(since) {
			continue
		}
		if bySession[e.SessionID] == nil {
			order = append(order, e.SessionID)
		}
		bySession[e.SessionID] = append(bySession[e.SessionID], e)
	}
	var out []replayAction
	for _, session := range order {
		// The broker knows the real program; a hook record names the agent's tool instead.
		facts, users := map[string]audit.Event{}, map[string]string{}
		for _, e := range bySession[session] {
			key := callKey(e.FullCommand)
			if e.ReportingLayer == "broker" && e.Executable != "" {
				facts[key] = e
			} else if _, ok := facts[key]; !ok && e.ReportingLayer != "hook" && e.Executable != "" {
				facts[key] = e
			}
			if users[key] == "" {
				if users[key] = e.UserEmail; users[key] == "" {
					users[key] = e.UserID
				}
			}
		}
		for _, call := range summarizeSessionCalls(bySession[session]).Calls {
			ran := call.Outcome == outcomeAllowed || call.Outcome == outcomeAllowedLimited || call.Outcome == outcomeFailed
			fields := strings.Fields(call.Action)
			if len(fields) == 0 || (!ran && call.Outcome != outcomeBlocked) {
				continue
			}
			key := callKey(call.Action)
			sc := policy.Scenario{Executable: fields[0], FullCommand: call.Action, Args: strings.Join(fields[1:], " ")}
			if f, ok := facts[key]; ok {
				sc.Executable, sc.Args = f.Executable, f.Arguments
			}
			sc.Executable = programName(sc.Executable)
			who := users[key]
			if who == "" {
				who = notRecorded
			}
			out = append(out, replayAction{who: who, at: parseEventTime(call.Timestamp), ran: ran, scenario: sc})
		}
	}
	return out
}

// splitPolicy returns the canonical text of a policy's permit and forbid rules.
func splitPolicy(text string) (permits, forbids map[string]bool) {
	permits, forbids = map[string]bool{}, map[string]bool{}
	ps, err := cedar.NewPolicySetFromBytes("replay.cedar", []byte(text))
	if err != nil {
		return
	}
	for _, p := range ps.Map() {
		if p.Effect() == cedar.Forbid {
			forbids[string(p.MarshalCedar())] = true
		} else {
			permits[string(p.MarshalCedar())] = true
		}
	}
	return
}

func forbidsOnly(forbids map[string]bool) string {
	parts := []string{"permit(principal, action, resource);"}
	for f := range forbids {
		parts = append(parts, f)
	}
	sort.Strings(parts[1:])
	return strings.Join(parts, "\n")
}

func changedRules(a, b map[string]bool) []string {
	var out []string
	for r := range a {
		if !b[r] {
			out = append(out, r)
		}
	}
	for r := range b {
		if !a[r] {
			out = append(out, r)
		}
	}
	return out
}

var cedarFactRe = regexp.MustCompile(`\b(context|principal)(?:\.|\s+has\s+|\[")(\w+)`)

// unreplayableFacts lists what the rules look at that history does not hold.
func unreplayableFacts(rules []string) []string {
	seen := map[string]bool{}
	for _, r := range rules {
		for _, m := range cedarFactRe.FindAllStringSubmatch(r, -1) {
			if m[1] == "context" && (m[2] == "executable" || m[2] == "full_command" || m[2] == "args") {
				continue
			}
			seen[m[1]+"."+m[2]] = true
		}
	}
	out := []string{}
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// replayRules replays the change in forbid rules from current to draft over the events.
func replayRules(current, draft string, events []audit.Event, since, now time.Time) (replaySummary, error) {
	sum := replaySummary{EventsRead: len(events), Days: []replayDay{}, Rows: []replayRow{}}
	// Events are in the order they arrived, so the first one is the oldest read.
	sum.Truncated = len(events) >= replayEventLimit && parseEventTime(events[0].Timestamp).After(since)
	currentPermits, currentForbids := splitPolicy(current)
	draftPermits, draftForbids := splitPolicy(draft)
	sum.PermitsChanged = len(changedRules(currentPermits, draftPermits)) > 0
	sum.Unreplayable = unreplayableFacts(changedRules(currentForbids, draftForbids))

	actions := replayActions(events, since)
	sum.CommandsReplayed = len(actions)
	scenarios := make([]policy.Scenario, len(actions))
	for i, a := range actions {
		scenarios[i] = a.scenario
	}
	report, err := policy.SimulatePolicySandbox(forbidsOnly(currentForbids), forbidsOnly(draftForbids), scenarios)
	if err != nil {
		return sum, err
	}

	type group struct{ who, change string }
	runs := map[group]int{}
	commands := map[group]map[string]int{}
	days := map[string]int{}
	people := map[string]bool{}
	for i, a := range actions {
		change := ""
		switch diff := report.DiffItems[i].DiffType; {
		case a.ran && diff == "ALLOWED_TO_DENIED":
			change = "denied"
			sum.NewlyDenied++
		case !a.ran && diff == "DENIED_TO_ALLOWED":
			change = "allowed"
			sum.NewlyAllowed++
		default:
			continue
		}
		g := group{a.who, change}
		runs[g]++
		if commands[g] == nil {
			commands[g] = map[string]int{}
		}
		commands[g][a.scenario.FullCommand]++
		days[a.at.UTC().Format("2006-01-02")]++
		if a.who != notRecorded {
			people[a.who] = true
		}
	}
	sum.People = len(people)
	for d := since.UTC().Truncate(24 * time.Hour); !d.After(now.UTC()); d = d.Add(24 * time.Hour) {
		day := d.Format("2006-01-02")
		sum.Days = append(sum.Days, replayDay{Day: day, Runs: days[day]})
	}
	for g, n := range runs {
		best := ""
		for c, count := range commands[g] {
			if best == "" || count > commands[g][best] || (count == commands[g][best] && c < best) {
				best = c
			}
		}
		sum.Rows = append(sum.Rows, replayRow{Who: g.who, Runs: n, Command: best, Change: g.change})
	}
	sort.Slice(sum.Rows, func(i, j int) bool {
		a, b := sum.Rows[i], sum.Rows[j]
		if a.Runs != b.Runs {
			return a.Runs > b.Runs
		}
		if a.Who != b.Who {
			return a.Who < b.Who
		}
		return a.Change < b.Change
	})
	if len(sum.Rows) > replayRowLimit {
		sum.MoreRows = len(sum.Rows) - replayRowLimit
		sum.Rows = sum.Rows[:replayRowLimit]
	}
	return sum, nil
}
