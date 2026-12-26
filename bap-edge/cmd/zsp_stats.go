package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"time"

	"bap-edge/internal/authz"
)

// approvalCounts is what a person was asked for in one session. A request cannot be edited before it is
// decided, so approved means accepted unchanged.
type approvalCounts struct {
	Session    string    `json:"session_id"`
	Asked      int       `json:"asked"`
	Approved   int       `json:"approved"`
	Denied     int       `json:"denied"`
	Unanswered int       `json:"unanswered"` // still waiting, or expired undecided
	Latest     time.Time `json:"latest"`
}

// countApprovals groups requests by session, the most recently asked first.
func countApprovals(requests []authz.PendingApproval) []approvalCounts {
	bySession := map[string]*approvalCounts{}
	for _, p := range requests {
		c := bySession[p.SessionID]
		if c == nil {
			c = &approvalCounts{Session: p.SessionID}
			bySession[p.SessionID] = c
		}
		c.Asked++
		switch p.Status {
		case "approved":
			c.Approved++
		case "denied":
			c.Denied++
		default:
			c.Unanswered++
		}
		if p.CreatedAt.After(c.Latest) {
			c.Latest = p.CreatedAt
		}
	}
	out := make([]approvalCounts, 0, len(bySession))
	for _, c := range bySession {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Latest.After(out[j].Latest) })
	return out
}

func runZSPStats(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("zsp stats", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	requests, err := authz.ListPendingApprovals(authz.ResolveZSPDir())
	if err != nil {
		return err
	}
	counts := countApprovals(requests)
	if *asJSON {
		return json.NewEncoder(w).Encode(counts)
	}
	if len(counts) == 0 {
		fmt.Fprintln(w, "No approval has been asked for on this machine.")
		return nil
	}
	fmt.Fprintln(w, "ASKED  APPROVED  DENIED  UNANSWERED  SESSION")
	for _, c := range counts {
		fmt.Fprintf(w, "%5d  %8d  %6d  %10d  %s\n", c.Asked, c.Approved, c.Denied, c.Unanswered, c.Session)
	}
	return nil
}
