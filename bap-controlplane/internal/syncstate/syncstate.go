// Package syncstate is the control plane's side of two-way audit sync.
//
// A workstation announces what it has not yet uploaded (Hello). The control plane answers with a
// Directive: do nothing, or sweep (upload what you hold). A sweep is demanded when an administrator
// asks for one, or when a workstation is checking in but has sent nothing for a while and says it holds
// unsent events. The workstation reports the outcome (Report), which clears an administrator's demand.
//
// A directive only asks a workstation to upload audit records it already holds. It cannot make the
// workstation run anything or read anything else.
//
// With a database attached (Persist), each check-in, request and report is written through, so a pending
// demand and the last report survive a restart or redeploy. Without one the state is in memory only, and
// what is lost comes back at the next check-in because every workstation announces itself again. Events
// are not written individually: they arrive constantly, and the last-event time is recovered the same way.
package syncstate

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ActionNone  = "none"
	ActionSweep = "sweep"

	ReasonAdmin   = "admin_request"
	ReasonBacklog = "backlog_unreported"

	DefaultStaleAfter = 5 * time.Minute
	DefaultCooldown   = 2 * time.Minute
	// A workstation that has not checked in for this long is reported as not checking in.
	DefaultSilentAfter = 10 * time.Minute
)

// Manifest is what a workstation says it holds.
type Manifest struct {
	Unsent       int    `json:"unsent"`
	OldestUnsent string `json:"oldest_unsent,omitempty"`
	TailHash     string `json:"tail_hash,omitempty"`
	Refused      int    `json:"refused,omitempty"` // held back by the control plane (HTTP 403)
	Version      string `json:"version,omitempty"`
}

// Directive is the control plane's answer to a check-in.
type Directive struct {
	Action   string `json:"action"`
	Reason   string `json:"reason,omitempty"`
	DemandID string `json:"demand_id,omitempty"`
}

// Report is the workstation's account of a sweep.
type Report struct {
	DemandID  string   `json:"demand_id,omitempty"`
	Sent      int      `json:"sent"`
	Remaining int      `json:"remaining"`
	Refused   int      `json:"refused,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

type demand struct {
	ID          string
	Reason      string
	RequestedAt time.Time
	By          string
}

type reportRecord struct {
	Report
	At  time.Time
	Why string // "requested" (an administrator asked), "backlog" (the control plane noticed) or ""
}

type state struct {
	lastEventAt time.Time
	lastHelloAt time.Time
	lastAutoAt  time.Time
	manifest    Manifest
	pending     *demand
	lastReport  *reportRecord
}

// Store holds sync state per workstation instance.
type Store struct {
	mu          sync.Mutex
	byInstance  map[string]*state
	seq         int
	StaleAfter  time.Duration
	Cooldown    time.Duration
	SilentAfter time.Duration
	db          *sql.DB
	// Write, when set, records a row in place of the database. Set it before serving.
	Write func(id, body string)
}

// stored is the written form of one workstation's state.
type stored struct {
	LastEventAt time.Time     `json:"last_event_at"`
	LastHelloAt time.Time     `json:"last_hello_at"`
	LastAutoAt  time.Time     `json:"last_auto_at"`
	Manifest    Manifest      `json:"manifest"`
	Pending     *storedDemand `json:"pending,omitempty"`
	LastReport  *storedReport `json:"last_report,omitempty"`
}

type storedDemand struct {
	ID          string    `json:"id"`
	Reason      string    `json:"reason"`
	RequestedAt time.Time `json:"requested_at"`
	By          string    `json:"by"`
}

type storedReport struct {
	Report
	At  time.Time `json:"at"`
	Why string    `json:"why,omitempty"`
}

// Persist attaches a database: it creates the table, loads every stored workstation, and from then on
// writes each change through. A nil database leaves the store in memory only.
func (s *Store) Persist(db *sql.DB) error {
	if db == nil {
		return nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS audit_sync_state (instance TEXT PRIMARY KEY, body TEXT NOT NULL)`); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT instance, body FROM audit_sync_state`)
	if err != nil {
		return err
	}
	defer rows.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Called again to reload what other nodes wrote.
	s.byInstance = map[string]*state{}
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			return err
		}
		if st := decode(body); st != nil { // one unreadable row must not stop the rest from loading
			s.byInstance[id] = st
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.db = db
	return nil
}

func decode(body string) *state {
	var in stored
	if err := json.Unmarshal([]byte(body), &in); err != nil {
		return nil
	}
	st := &state{lastEventAt: in.LastEventAt, lastHelloAt: in.LastHelloAt, lastAutoAt: in.LastAutoAt, manifest: in.Manifest}
	if in.Pending != nil {
		st.pending = &demand{ID: in.Pending.ID, Reason: in.Pending.Reason, RequestedAt: in.Pending.RequestedAt, By: in.Pending.By}
	}
	if in.LastReport != nil {
		st.lastReport = &reportRecord{Report: in.LastReport.Report, At: in.LastReport.At, Why: in.LastReport.Why}
	}
	return st
}

// Apply takes over a row another node wrote.
func (s *Store) Apply(id, body string) {
	if st := decode(body); st != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.byInstance[id] = st
	}
}

// save writes one workstation through to the database. The caller holds s.mu.
func (s *Store) save(id string, st *state) {
	if s.db == nil || st == nil {
		return
	}
	in := stored{LastEventAt: st.lastEventAt, LastHelloAt: st.lastHelloAt, LastAutoAt: st.lastAutoAt, Manifest: st.manifest}
	if st.pending != nil {
		in.Pending = &storedDemand{ID: st.pending.ID, Reason: st.pending.Reason, RequestedAt: st.pending.RequestedAt, By: st.pending.By}
	}
	if st.lastReport != nil {
		in.LastReport = &storedReport{Report: st.lastReport.Report, At: st.lastReport.At, Why: st.lastReport.Why}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return
	}
	if s.Write != nil {
		s.Write(id, string(body))
		return
	}
	_, _ = s.db.Exec(`INSERT INTO audit_sync_state (instance, body) VALUES (?, ?) ON CONFLICT(instance) DO UPDATE SET body = excluded.body`, id, string(body))
}

func New() *Store {
	return &Store{byInstance: map[string]*state{}, StaleAfter: DefaultStaleAfter, Cooldown: DefaultCooldown, SilentAfter: DefaultSilentAfter}
}

func (s *Store) get(instance string) *state {
	st := s.byInstance[instance]
	if st == nil {
		st = &state{}
		s.byInstance[instance] = st
	}
	return st
}

// NoteEvent records that an event from this workstation was received.
func (s *Store) NoteEvent(instance string, at time.Time) {
	if instance == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.get(instance); at.After(st.lastEventAt) {
		st.lastEventAt = at
	}
}

// Hello records a check-in and decides what the workstation should do.
func (s *Store) Hello(instance string, m Manifest, now time.Time) Directive {
	if instance == "" {
		return Directive{Action: ActionNone}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.get(instance)
	st.lastHelloAt, st.manifest = now, m
	defer s.save(instance, st)
	if st.pending != nil {
		return Directive{Action: ActionSweep, Reason: st.pending.Reason, DemandID: st.pending.ID}
	}
	if m.Unsent > 0 && (st.lastEventAt.IsZero() || now.Sub(st.lastEventAt) > s.StaleAfter) && now.Sub(st.lastAutoAt) > s.Cooldown {
		st.lastAutoAt = now
		s.seq++
		return Directive{Action: ActionSweep, Reason: ReasonBacklog, DemandID: "auto-" + strconv.FormatInt(now.Unix(), 10) + "-" + strconv.Itoa(s.seq)}
	}
	return Directive{Action: ActionNone}
}

// Request demands a sweep from each named workstation, returning how many were asked. An administrator
// asking again while a demand is pending does not stack demands.
func (s *Store) Request(instances []string, by string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range instances {
		if id == "" {
			continue
		}
		st := s.get(id)
		if st.pending == nil {
			s.seq++
			st.pending = &demand{ID: "req-" + strconv.FormatInt(now.Unix(), 10) + "-" + strconv.Itoa(s.seq), Reason: ReasonAdmin, RequestedAt: now, By: by}
			s.save(id, st)
		}
		n++
	}
	return n
}

// Report records the outcome of a sweep. A report for a demand clears it; a report with another id
// (or none) leaves a pending demand in place so an unrelated upload cannot hide a request.
func (s *Store) Report(instance string, r Report, now time.Time) {
	if instance == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.get(instance)
	demanded := st.pending != nil && r.DemandID == st.pending.ID
	if demanded {
		st.pending = nil
	}
	why := ""
	switch {
	case demanded:
		why = "requested"
	case strings.HasPrefix(r.DemandID, "auto-"):
		why = "backlog"
	}
	st.lastReport = &reportRecord{Report: r, At: now, Why: why}
	st.manifest.Unsent = r.Remaining
	st.manifest.Refused = r.Refused
	s.save(instance, st)
}

// Instances lists every workstation this store knows.
func (s *Store) Instances() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.byInstance))
	for id := range s.byInstance {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Row is one workstation in the console.
type Row struct {
	InstanceID    string `json:"instance_id"`
	Status        string `json:"status"` // in_sync | backlog | sweep_requested | not_checking_in
	LastEventAt   string `json:"last_event_at,omitempty"`
	LastHelloAt   string `json:"last_hello_at,omitempty"`
	Unsent        int    `json:"unsent"`
	OldestUnsent  string `json:"oldest_unsent,omitempty"`
	Refused       int    `json:"refused,omitempty"`
	Version       string `json:"version,omitempty"`
	RequestedAt   string `json:"requested_at,omitempty"`
	RequestedBy   string `json:"requested_by,omitempty"`
	LastSweepAt   string `json:"last_sweep_at,omitempty"`
	LastSweepSent int    `json:"last_sweep_sent,omitempty"`
	LastSweepLeft int    `json:"last_sweep_remaining,omitempty"`
	LastSweepWhy  string `json:"last_sweep_why,omitempty"` // requested | backlog | "" (the workstation's own flush)
	LastSweepErr  string `json:"last_sweep_error,omitempty"`
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Snapshot is every known workstation, worst first.
func (s *Store) Snapshot(now time.Time) []Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := make([]Row, 0, len(s.byInstance))
	for id, st := range s.byInstance {
		r := Row{InstanceID: id, LastEventAt: stamp(st.lastEventAt), LastHelloAt: stamp(st.lastHelloAt),
			Unsent: st.manifest.Unsent, OldestUnsent: st.manifest.OldestUnsent, Refused: st.manifest.Refused, Version: st.manifest.Version}
		switch {
		case st.pending != nil:
			r.Status, r.RequestedAt, r.RequestedBy = "sweep_requested", stamp(st.pending.RequestedAt), st.pending.By
		case !st.lastHelloAt.IsZero() && now.Sub(st.lastHelloAt) > s.SilentAfter:
			r.Status = "not_checking_in"
		case st.manifest.Unsent > 0:
			r.Status = "backlog"
		default:
			r.Status = "in_sync"
		}
		if lr := st.lastReport; lr != nil {
			r.LastSweepAt, r.LastSweepSent, r.LastSweepLeft = stamp(lr.At), lr.Sent, lr.Remaining
			r.LastSweepWhy = lr.Why
			if len(lr.Errors) > 0 {
				r.LastSweepErr = lr.Errors[0]
			}
		}
		rows = append(rows, r)
	}
	rank := map[string]int{"sweep_requested": 0, "not_checking_in": 1, "backlog": 2, "in_sync": 3}
	sort.Slice(rows, func(i, j int) bool {
		if rank[rows[i].Status] != rank[rows[j].Status] {
			return rank[rows[i].Status] < rank[rows[j].Status]
		}
		return rows[i].InstanceID < rows[j].InstanceID
	})
	return rows
}
