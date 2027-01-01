package discovery

// What was found, compared with what the organization approved (backlog B22).

import (
	"sort"
	"strings"
	"time"
)

// Approved is one entry of the registry. With a signature it is matched on what is run, whatever
// it is called; without one, on its name.
type Approved struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Signature string `json:"signature,omitempty"`
}

// Unknown is something found that the registry does not hold. Somebody owns it and has until
// DecideBy to approve or remove it.
type Unknown struct {
	Asset
	DecideBy time.Time `json:"decide_by"`
	Overdue  bool      `json:"overdue"`
}

type Comparison struct {
	Known           []Asset    `json:"known"`
	Unknown         []Unknown  `json:"unknown"`
	ApprovedNotSeen []Approved `json:"approved_not_seen"`
}

// Assets returns every asset, ordered by ID.
func (s *Inventory) Assets() []Asset {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (e Approved) matches(a Asset) bool {
	if e.Kind != a.Kind {
		return false
	}
	if e.Signature != "" {
		return e.Signature == a.Signature
	}
	return strings.EqualFold(e.Name, a.Name)
}

// Compare sorts the assets that are present into known and unknown, and lists the approved entries
// that nothing present matches. A tool call is evidence of use, not an installed thing.
func Compare(assets []Asset, registry []Approved, decideWithin time.Duration, now time.Time) Comparison {
	out := Comparison{Known: []Asset{}, Unknown: []Unknown{}, ApprovedNotSeen: []Approved{}}
	seen := make([]bool, len(registry))
	for _, a := range assets {
		if a.State != "present" || a.Kind == "mcp_call" {
			continue
		}
		known := false
		for i, e := range registry {
			if e.matches(a) {
				known, seen[i] = true, true
			}
		}
		if known {
			out.Known = append(out.Known, a)
			continue
		}
		due := a.FirstSeen.Add(decideWithin)
		out.Unknown = append(out.Unknown, Unknown{Asset: a, DecideBy: due, Overdue: now.After(due)})
	}
	for i, e := range registry {
		if !seen[i] {
			out.ApprovedNotSeen = append(out.ApprovedNotSeen, e)
		}
	}
	return out
}
