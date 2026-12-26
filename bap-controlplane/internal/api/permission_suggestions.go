package api

import (
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
)

// Permission suggestions: what the fleet's own history says about the toggles.
//
// The control plane already receives every decision the workstations make. This reads it back to
// answer two questions for the administrator: which switch is costing people approvals (candidates to
// loosen), and which allowed switch was in use in sessions that were later blocked for tampering or
// credential access (candidates to tighten). It only reports; a person applies any change, because
// evidence an agent can influence must never widen its own permissions. It carries canonical action
// names and counts, never command lines, which can hold secrets.

const (
	suggestionMinPrompts   = 5
	suggestionMaxWindowDay = 90
	suggestionEventLimit   = 50000
)

type toggleUsage struct {
	Toggle   string   `json:"toggle"`
	Label    string   `json:"label"`
	Tier     string   `json:"tier"`
	Events   int      `json:"events"`
	Allowed  int      `json:"allowed"`
	Pending  int      `json:"pending_approval"`
	Denied   int      `json:"denied"`
	Sessions int      `json:"sessions"`
	Users    int      `json:"users"`
	Actions  []string `json:"actions"` // most frequent canonical actions, no command text
	Flagged  int      `json:"flagged_sessions"`
}

type permissionSuggestion struct {
	Toggle   string   `json:"toggle"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // loosen | review | tighten
	Current  string   `json:"current"`
	Suggest  string   `json:"suggest"`
	Risk     string   `json:"risk"`
	Reason   string   `json:"reason"`
	Prompts  int      `json:"prompts"`
	Sessions int      `json:"sessions"`
	Users    int      `json:"users"`
	Actions  []string `json:"actions"`
	// WouldStopPrompting is the replay: how many approval prompts in the window the change would have removed.
	WouldStopPrompting int    `json:"would_stop_prompting"`
	Caution            string `json:"caution,omitempty"`
}

type permissionSuggestions struct {
	WindowDays  int                    `json:"window_days"`
	EventsRead  int                    `json:"events_read"`
	Suggestions []permissionSuggestion `json:"suggestions"`
	Usage       []toggleUsage          `json:"usage"`
}

func toggleFor(toggles []policy.PermissionToggle, action string) (policy.PermissionToggle, bool) {
	for _, t := range toggles {
		for _, pat := range t.Actions {
			if ok, _ := path.Match(pat, action); ok {
				return t, true
			}
		}
	}
	return policy.PermissionToggle{}, false
}

func buildPermissionSuggestions(events []audit.Event, tiers map[string]string, now time.Time, days int) permissionSuggestions {
	toggles, _ := policy.PermissionCatalog()
	since := now.AddDate(0, 0, -days)
	out := permissionSuggestions{WindowDays: days, Suggestions: []permissionSuggestion{}, Usage: []toggleUsage{}}

	type agg struct {
		usage        toggleUsage
		sessions     map[string]bool
		users        map[string]bool
		pendSessions map[string]bool
		pendUsers    map[string]bool
		allowSess    map[string]bool
		actions      map[string]int
	}
	by := map[string]*agg{}
	for _, t := range toggles {
		by[t.ID] = &agg{usage: toggleUsage{Toggle: t.ID, Label: t.Label, Tier: tiers[t.ID]}, sessions: map[string]bool{}, users: map[string]bool{},
			pendSessions: map[string]bool{}, pendUsers: map[string]bool{}, allowSess: map[string]bool{}, actions: map[string]int{}}
	}
	flagged := map[string]bool{}
	for _, e := range events {
		ts, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil || ts.Before(since) {
			continue
		}
		out.EventsRead++
		d := strings.ToLower(e.Decision)
		why := strings.ToLower(e.Reason)
		if strings.Contains(d, "deny") && (strings.Contains(why, "tamper") || strings.Contains(why, "credential")) && e.SessionID != "" {
			flagged[e.SessionID] = true
		}
	}
	for _, e := range events {
		ts, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil || ts.Before(since) || e.CanonicalAction == "" {
			continue
		}
		t, ok := toggleFor(toggles, strings.ToLower(e.CanonicalAction))
		if !ok {
			continue
		}
		a := by[t.ID]
		a.usage.Events++
		a.actions[e.CanonicalAction]++
		who := e.UserEmail
		if who == "" {
			who = e.UserID
		}
		if e.SessionID != "" {
			a.sessions[e.SessionID] = true
		}
		if who != "" {
			a.users[who] = true
		}
		switch d := strings.ToLower(e.Decision); {
		case d == "pending_approval" || d == "handed_off":
			a.usage.Pending++
			if e.SessionID != "" {
				a.pendSessions[e.SessionID] = true
			}
			if who != "" {
				a.pendUsers[who] = true
			}
		case strings.Contains(d, "deny") || strings.Contains(d, "block"):
			a.usage.Denied++
		case strings.Contains(d, "allow"):
			a.usage.Allowed++
			if e.SessionID != "" {
				a.allowSess[e.SessionID] = true
			}
		}
	}

	top := func(m map[string]int) []string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if m[keys[i]] != m[keys[j]] {
				return m[keys[i]] > m[keys[j]]
			}
			return keys[i] < keys[j]
		})
		if len(keys) > 5 {
			keys = keys[:5]
		}
		return keys
	}
	for _, t := range toggles {
		a := by[t.ID]
		a.usage.Sessions, a.usage.Users, a.usage.Actions = len(a.sessions), len(a.users), top(a.actions)
		for s := range a.allowSess {
			if flagged[s] {
				a.usage.Flagged++
			}
		}
		out.Usage = append(out.Usage, a.usage)

		switch a.usage.Tier {
		case "approve":
			if a.usage.Pending >= suggestionMinPrompts {
				kind, reason := "loosen", ""
				if t.Risk == "high" {
					kind = "review"
					reason = "High-risk switch: shown so you can decide, never recommended. "
				}
				s := permissionSuggestion{Toggle: t.ID, Label: t.Label, Kind: kind, Current: "approve", Suggest: "allow", Risk: t.Risk,
					Prompts: a.usage.Pending, Sessions: len(a.pendSessions), Users: len(a.pendUsers), Actions: top(a.actions), WouldStopPrompting: a.usage.Pending,
					Reason: reason + strconv.Itoa(a.usage.Pending) + " approval prompt(s) in " + strconv.Itoa(days) + " days from " + strconv.Itoa(len(a.pendUsers)) + " user(s) for " + t.Label + "."}
				for sess := range a.pendSessions {
					if flagged[sess] {
						s.Caution = "Some of these prompts came from sessions that were later blocked for tampering or credential access."
						break
					}
				}
				out.Suggestions = append(out.Suggestions, s)
			}
		case "allow":
			if a.usage.Flagged > 0 {
				out.Suggestions = append(out.Suggestions, permissionSuggestion{Toggle: t.ID, Label: t.Label, Kind: "tighten", Current: "allow", Suggest: "approve", Risk: t.Risk,
					Sessions: a.usage.Flagged, Users: len(a.users), Actions: top(a.actions),
					Reason: strconv.Itoa(a.usage.Flagged) + " session(s) that used " + t.Label + " were also blocked for tampering or credential access. Review before leaving it open."})
			}
		}
	}
	sort.SliceStable(out.Suggestions, func(i, j int) bool {
		return out.Suggestions[i].Prompts+out.Suggestions[i].Sessions > out.Suggestions[j].Prompts+out.Suggestions[j].Sessions
	})
	return out
}

// handlePermissionSuggestions serves GET /api/v1/admin/policy/suggestions?days=7 (administrator only).
func (s *Server) handlePermissionSuggestions(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminCaller(r) {
		writeError(w, http.StatusUnauthorized, "Administrator authentication required")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > suggestionMaxWindowDay {
			writeError(w, http.StatusBadRequest, "days must be between 1 and "+strconv.Itoa(suggestionMaxWindowDay))
			return
		}
		days = n
	}
	var events []audit.Event
	if s.auditStore != nil {
		events = s.auditStore.List(suggestionEventLimit)
	}
	writeJSON(w, http.StatusOK, buildPermissionSuggestions(events, s.policyStore.EffectivePermissionTiers(), time.Now().UTC(), days))
}
