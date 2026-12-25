package api

import (
	"net/http"
	"sort"
	"sync"
	"time"
)

// Machine events are what the admin Events tab shows: registrations, heartbeats, syncs, refusals
// and admin changes. They are an operational feed, not evidence; the signed audit chain is separate.
//
// shortcut: held in memory, so a single node's restart empties it; persist it when a deployment needs
// history. Several nodes keep the newest rows in node_event (node_events.go).
const (
	eventsPerKind = 500             // capped per kind, so heartbeats cannot push out registrations
	eventRepeat   = 5 * time.Minute // identical events this close together become one row with a count
)

type machineEvent struct {
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Count   int       `json:"count"`
	Kind    string    `json:"kind"`
	Machine string    `json:"machine,omitempty"` // workstation instance id
	Name    string    `json:"name,omitempty"`    // filled in when read
	Detail  string    `json:"detail,omitempty"`
}

func (e *machineEvent) key() string { return e.Kind + "\x00" + e.Machine + "\x00" + e.Detail }

type eventLog struct {
	mu     sync.Mutex
	byKind map[string][]*machineEvent
	open   map[string]*machineEvent
	// publish, when set, sends a new event to the other nodes.
	publish func(machineEvent)
}

func (l *eventLog) add(kind, machine, detail string) {
	now := time.Now().UTC()
	// machine and detail can come from a workstation: keep them short.
	e := &machineEvent{First: now, Last: now, Count: 1, Kind: kind, Machine: clipText(machine, 128), Detail: clipText(detail, 300)}
	if l.publish != nil {
		l.publish(*e)
	}
	l.keep(e)
}

// keep adds the event, or counts it on the row it repeats.
func (l *eventLog) keep(e *machineEvent) {
	kind := e.Kind
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byKind == nil {
		l.byKind, l.open = map[string][]*machineEvent{}, map[string]*machineEvent{}
	}
	if prev := l.open[e.key()]; prev != nil && e.First.Sub(prev.First).Abs() < eventRepeat {
		prev.Count++
		if e.Last.After(prev.Last) {
			prev.Last = e.Last
		}
		return
	}
	list := append(l.byKind[kind], e)
	l.open[e.key()] = e
	if len(list) > eventsPerKind {
		if old := list[0]; l.open[old.key()] == old {
			delete(l.open, old.key())
		}
		list = list[1:]
	}
	l.byKind[kind] = list
}

// snapshot returns copies, newest first.
func (l *eventLog) snapshot() []machineEvent {
	l.mu.Lock()
	out := []machineEvent{}
	for _, list := range l.byKind {
		for _, e := range list {
			out = append(out, *e)
		}
	}
	l.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

func (s *Server) handleMachineEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	names := map[string]string{}
	if s.registry != nil {
		for _, a := range s.registry.List() {
			name := a.Hostname
			if a.UserEmail != "" {
				name += " · " + a.UserEmail
			}
			if a.InstanceID != "" && name != "" {
				names[a.InstanceID] = name
			}
		}
	}
	events := s.events.snapshot()
	for i := range events {
		events[i].Name = names[events[i].Machine]
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
