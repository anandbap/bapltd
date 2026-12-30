package sessionhistory

import (
	"strings"
	"testing"
)

func TestReviewSaysWhatWentWell(t *testing.T) {
	rep := &Report{ApprovedBy: map[string]int{SourcePolicy: 3}, brokerPolicy: 3, brokerAllowed: 4, Totals: ReviewTotals{RealSessions: 2},
		Sessions: []ReviewSession{{Events: 2, Prompts: 1, Layers: []string{"broker", "hook"}}, {Events: 2, Layers: []string{"broker"}}}}
	wentWell(rep)
	got := strings.Join(rep.WentWell, "\n")
	for _, want := range []string{"3 of 4 allowed", "1 of 2 session", "auto-approve"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}
