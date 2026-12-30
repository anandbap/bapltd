package api

// What agent instances asked for, for the /agents dashboard and for watch mode.
//
// Watch mode is grant rules with enforcement off: nothing is refused, and every operation an agent is
// given a grant for is remembered. From those the control plane proposes rules, which take effect only
// when an administrator saves them with enforcement on.

import (
	"database/sql"
	"log"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/types"
)

const (
	maxRecentAgentCalls  = 500
	maxEndedShown        = 500
	maxAgentObservations = 5000
)

type agentCall struct {
	Time       time.Time `json:"time"`
	InstanceID string    `json:"instance_id"`
	AgentType  string    `json:"agent_type"`
	Action     string    `json:"action"`
	Resource   string    `json:"resource"`
	Allowed    bool      `json:"allowed"`
	Reason     string    `json:"reason,omitempty"`
}

type suggestedRule struct {
	policy.GrantRule
	Seen int `json:"seen"`
}

type agentActivity struct {
	mu       sync.Mutex
	recent   []agentCall
	observed map[policy.GrantRule]int
	db       *sql.DB
	// publish, when set, sends a new call to the other nodes.
	publish func(agentCall)
}

func newAgentActivity(db *sql.DB) *agentActivity {
	a := &agentActivity{observed: map[policy.GrantRule]int{}}
	if db == nil {
		return a
	}
	if err := a.load(db); err != nil {
		log.Printf("[WARN] watch-mode observations are in memory only: %v", err)
	}
	return a
}

func (a *agentActivity) load(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS agent_observations (agent_type TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY (agent_type, action, resource))`); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT agent_type, action, resource, seen FROM agent_observations`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r policy.GrantRule
		var seen int
		if err := rows.Scan(&r.AgentType, &r.Action, &r.Resource, &seen); err != nil {
			return err
		}
		a.observed[r] = seen
	}
	if err := rows.Err(); err != nil {
		return err
	}
	a.db = db
	return nil
}

func (a *agentActivity) record(c agentCall) {
	if a.publish != nil {
		a.publish(c)
	}
	a.keep(c)
}

func (a *agentActivity) keep(c agentCall) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recent = append(a.recent, c)
	if len(a.recent) > maxRecentAgentCalls {
		a.recent = append(a.recent[:0], a.recent[len(a.recent)-maxRecentAgentCalls:]...)
	}
}

func (a *agentActivity) observe(rule policy.GrantRule) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, known := a.observed[rule]; !known && len(a.observed) >= maxAgentObservations {
		return
	}
	a.observed[rule]++
	if a.db != nil {
		if _, err := a.db.Exec(`INSERT INTO agent_observations VALUES (?, ?, ?, 1) ON CONFLICT(agent_type, action, resource) DO UPDATE SET seen = agent_observations.seen + 1`, rule.AgentType, rule.Action, rule.Resource); err != nil {
			log.Printf("[WARN] a watch-mode observation was not saved: %v", err)
		}
	}
}

func (a *agentActivity) snapshot(current []policy.GrantRule) ([]agentCall, []suggestedRule) {
	a.mu.Lock()
	defer a.mu.Unlock()
	calls := make([]agentCall, 0, len(a.recent))
	for i := len(a.recent) - 1; i >= 0; i-- {
		calls = append(calls, a.recent[i])
	}
	have := map[policy.GrantRule]bool{}
	for _, r := range current {
		// A rule that has lapsed is worth suggesting again.
		if time.Now().Before(r.Until) {
			have[r.Key()] = true
		}
	}
	suggested := []suggestedRule{}
	// The table holds what every node on the database has seen.
	if a.db != nil {
		if err := a.load(a.db); err != nil {
			log.Printf("[WARN] read watch-mode observations: %v", err)
		}
	}
	for r, seen := range a.observed {
		if !have[r] {
			suggested = append(suggested, suggestedRule{r, seen})
		}
	}
	sort.Slice(suggested, func(i, j int) bool {
		x, y := suggested[i].GrantRule, suggested[j].GrantRule
		if x.AgentType != y.AgentType {
			return x.AgentType < y.AgentType
		}
		if x.Action != y.Action {
			return x.Action < y.Action
		}
		return x.Resource < y.Resource
	})
	return calls, suggested
}

// suggestedResource turns the resource of one call into the resource of a rule: an ID and everything
// after it becomes "*". It returns "" for a resource no rule should be proposed for. The resource is
// chosen by the agent, so one that already contains a wildcard is never turned into a suggestion.
func suggestedResource(resource string) string {
	if resource == "" || strings.ContainsAny(resource, "* \t\r\n") || len(resource) > 180 {
		return ""
	}
	p, _, hasQuery := strings.Cut(resource, "?")
	if !strings.HasPrefix(p, "/") {
		if hasQuery {
			return ""
		}
		return resource
	}
	segments := strings.Split(p[1:], "/")
	for i, s := range segments {
		// Never widen to "/*": there has to be a fixed segment in front of the ID.
		if i > 0 && looksLikeID(s) {
			return "/" + strings.Join(segments[:i], "/") + "/*"
		}
	}
	return p
}

func looksLikeID(s string) bool {
	if s == "" {
		return false
	}
	digits, hex := 0, 0
	for _, c := range strings.ToLower(s) {
		switch {
		case c >= '0' && c <= '9':
			digits++
			hex++
		case c >= 'a' && c <= 'f', c == '-':
			hex++
		}
	}
	return digits == len(s) || (hex == len(s) && len(s) >= 12 && digits > 0)
}

// recordAgentCall notes one grant decision, in memory and in the audit log; grant is nil for a refusal. While rules are not enforced it also remembers what was
// granted, for the instance's type and for the types above it, because enforced rules ask all of them.
func (s *Server) recordAgentCall(inst *instances.Instance, action, resource, sessionID, refusal string, grant *types.AcquireGrantResponse) {
	s.auditGrantDecision(inst, action, resource, sessionID, refusal, grant)
	s.agentActivity.record(agentCall{Time: time.Now().UTC(), InstanceID: inst.ID, AgentType: inst.Definition,
		Action: action, Resource: resource, Allowed: refusal == "", Reason: refusal})
	if refusal != "" || s.policyStore.GrantRules().Enforce {
		return
	}
	pattern := suggestedResource(resource)
	if pattern == "" || action == "" || strings.ContainsAny(action, "* \t\r\n") || len(action) > 180 {
		return
	}
	for in, hops := inst, 0; in != nil && hops < 64; hops++ {
		s.agentActivity.observe(policy.GrantRule{AgentType: in.Definition, Action: action, Resource: pattern})
		if in.Parent == "" {
			return
		}
		in, _ = s.instances.Get(in.Parent)
	}
}

// handleAgentOverview is everything the /agents dashboard shows, in one read.
func (s *Server) handleAgentOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	rules := s.policyStore.GrantRules()
	calls, suggested := s.agentActivity.snapshot(rules.Rules)
	type agentRow struct {
		ID        string    `json:"instance_id"`
		AgentType string    `json:"agent_type"`
		Parent    string    `json:"parent,omitempty"`
		Status    string    `json:"status"`
		Host      string    `json:"host,omitempty"`
		CreatedAt time.Time `json:"created_at"`
	}
	agents := []agentRow{}
	for _, in := range s.instances.List("") {
		status := in.Status
		if status == "active" && !s.instances.Usable(in.ID) {
			status = "revoked"
		}
		agents = append(agents, agentRow{in.ID, in.Definition, in.Parent, status, in.Host, in.CreatedAt})
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].CreatedAt.After(agents[j].CreatedAt) })
	// Ended instances are kept for good, so only the newest are listed. Running ones always are.
	total, past := len(agents), 0
	agents = slices.DeleteFunc(agents, func(a agentRow) bool {
		if a.Status != "active" {
			past++
		}
		return a.Status != "active" && past > maxEndedShown
	})
	type workstation struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	workstations := []workstation{}
	for _, a := range s.registry.List() {
		workstations = append(workstations, workstation{a.AgentID, a.Hostname})
	}
	sort.Slice(workstations, func(i, j int) bool { return workstations[i].ID < workstations[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{
		"enforce": rules.Enforce, "rules": rules.Rules, "suggested": suggested, "agents": agents, "calls": calls,
		"agents_total": total,
		// Who may decide an access request: only a person signed in at an identity provider.
		"signin":     s.signInState(r),
		"host_trust": rules.HostTrust, "roles": s.policyStore.AgentRoles(),
		"requests": s.approvalsWithLaptops(), "workstations": workstations,
	})
}

// approvalsWithLaptops adds to each approval how many laptops run that code now, and names a few.
func (s *Server) approvalsWithLaptops() any {
	hosts := map[string]map[string]bool{}
	for _, in := range s.instances.List("") {
		if in.Status != "active" || !s.instances.Usable(in.ID) {
			continue
		}
		if hosts[in.Fingerprint] == nil {
			hosts[in.Fingerprint] = map[string]bool{}
		}
		hosts[in.Fingerprint][in.Host] = true
	}
	type row struct {
		policy.AgentApproval
		Laptops int      `json:"laptops,omitempty"`
		Hosts   []string `json:"hosts,omitempty"`
	}
	out := []row{}
	for _, a := range s.policyStore.AgentApprovals() {
		names := slices.Sorted(maps.Keys(hosts[a.Fingerprint]))
		out = append(out, row{a, len(names), names[:min(len(names), 3)]})
	}
	return out
}

// signInState says whether administrator sign-in is set up here, and who this browser is signed in as.
func (s *Server) signInState(r *http.Request) map[string]any {
	email := ""
	if who, ok := s.signedIn(r); ok && who.Role == roleAdmin {
		email = who.Email
	}
	return map[string]any{"on": s.adminSignInOn() && len(s.signInProviders()) > 0, "email": email}
}
