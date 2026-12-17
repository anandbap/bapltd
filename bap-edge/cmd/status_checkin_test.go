package cmd

import (
	"strings"
	"testing"

	"bap-edge/internal/audit"
)

func TestCheckInNoteSaysWhyThereIsNoVerdict(t *testing.T) {
	if got := checkInNote(audit.CheckInResult{}, false); !strings.Contains(got, "older build") {
		t.Errorf("no attempt at all must point at an older build or a missing daemon: %q", got)
	}
	got := checkInNote(audit.CheckInResult{At: "2026-12-17T23:30:00Z", Outcome: "failed", Detail: "sync endpoint returned HTTP 403"}, true)
	for _, want := range []string{"23:30:00Z", "failed", "HTTP 403"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing %q", got, want)
		}
	}
}
