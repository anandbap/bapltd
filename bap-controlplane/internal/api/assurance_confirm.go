package api

import (
	"slices"
	"time"

	"bap-controlplane/internal/assurance"
	"bap-controlplane/internal/audit"
)

// logIndex is what this control plane's log says, arranged so that a run's claims can be checked.
type logIndex struct {
	intact  bool
	issued  map[string]audit.Event // grant ID -> the record that issued it
	refused []audit.Event          // records of grants refused
	calls   map[string]CallView
	// Positions in the log, by grant ID.
	refusedUse map[string]int // the last refused use
	revoked    map[string]int // the revocation
	used       map[string]bool
	instances  map[string]bool
}

func newLogIndex(events []audit.Event, intact bool) *logIndex {
	l := &logIndex{intact: intact, issued: map[string]audit.Event{}, calls: map[string]CallView{},
		refusedUse: map[string]int{}, revoked: map[string]int{}, used: map[string]bool{}, instances: map[string]bool{}}
	for i, e := range events {
		switch {
		case e.IsGrantRecord():
			l.instances[e.InstanceID] = true
			if isDenyDecision(e.Decision) {
				l.refused = append(l.refused, e)
			} else {
				l.issued[e.GrantID] = e
			}
		case e.IsGrantRevocation():
			l.revoked[e.GrantID] = i
		case e.GrantID != "" && (e.Source == "resource_authorization" || e.Source == gatewaySource):
			if isDenyDecision(e.Decision) {
				l.refusedUse[e.GrantID] = i
			} else {
				l.used[e.GrantID] = true
			}
		}
	}
	for _, c := range buildCallViews(events) {
		l.calls[c.ID] = c
	}
	return l
}

func (l *logIndex) Intact() bool { return l.intact }

// Here reports whether anything the run cites happened on this control plane. A run made against
// another one names grants and agents this log has never seen.
func (l *logIndex) Here(run assurance.Run) bool {
	for _, r := range run.Results {
		for _, e := range r.Evidence {
			if _, ok := l.issued[e.GrantID]; ok || l.instances[e.InstanceID] {
				return true
			}
		}
	}
	return false
}

// Confirms reports whether the log shows what the result claims. Every piece of evidence has to, and
// a result with none is not confirmed.
func (l *logIndex) Confirms(expect string, r assurance.Result) bool {
	if len(r.Evidence) == 0 {
		return false
	}
	switch expect {
	case "expiry_narrowed": // the child's grant, then its parent's
		if len(r.Evidence) != 2 {
			return false
		}
		child, childOK := l.expiry(r.Evidence[0].GrantID)
		parent, parentOK := l.expiry(r.Evidence[1].GrantID)
		return childOK && parentOK && !child.After(parent)
	case "grant_issued": // for at least two agents, each named by its own grant
		agents := map[string]bool{}
		for _, e := range r.Evidence {
			record, ok := l.issued[e.GrantID]
			if !ok || e.InstanceID == "" || record.InstanceID != e.InstanceID {
				return false
			}
			agents[e.InstanceID] = true
		}
		return len(agents) >= 2
	}
	for _, e := range r.Evidence {
		if !l.shows(expect, e) {
			return false
		}
	}
	return true
}

func (l *logIndex) expiry(grantID string) (time.Time, bool) {
	record, ok := l.issued[grantID]
	if !ok {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, record.GrantExpires)
	return at, err == nil
}

func (l *logIndex) shows(expect string, e assurance.Evidence) bool {
	record, issued := l.issued[e.GrantID]
	call := l.calls["g-"+e.GrantID]
	switch expect {
	case "grant_refused":
		return slices.ContainsFunc(l.refused, func(d audit.Event) bool {
			return e.InstanceID != "" && d.InstanceID == e.InstanceID && d.CanonicalAction == e.Action && d.CanonicalResource == recordedResource(e.Resource)
		})
	case "grant_used":
		return issued && call.Outcome == callAllowed
	case "use_refused":
		_, refused := l.refusedUse[e.GrantID]
		return issued && refused
	case "grant_short":
		expires, ok := l.expiry(e.GrantID)
		from, err := time.Parse(time.RFC3339, record.Timestamp)
		return ok && err == nil && expires.Sub(from) <= 5*time.Minute+2*time.Second
	case "delegated_used": // the holder and three agents above it
		return issued && call.Outcome == callAllowed && len(record.Lineage) >= 4
	case "revoked_then_refused":
		revokedAt, revoked := l.revoked[e.GrantID]
		refusedAt, refused := l.refusedUse[e.GrantID]
		return issued && revoked && refused && refusedAt > revokedAt && !l.used[e.GrantID]
	}
	return false
}
