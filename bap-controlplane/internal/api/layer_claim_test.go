package api

import (
	"testing"

	"bap-controlplane/internal/audit"
)

// A command that mentions a URL and a secret was still only seen by whoever reported it.
func TestCallsCreditOnlyReportedLayers(t *testing.T) {
	for _, reported := range []string{"broker", ""} {
		calls := summarizeSessionCalls([]audit.Event{{
			EventID: "e1", SessionID: "s1", ReportingLayer: reported, Decision: "allow",
			FullCommand: "curl https://example.com/.env",
		}}).Calls
		if len(calls) != 1 {
			t.Fatalf("calls: %+v", calls)
		}
		want := 0
		if reported != "" {
			want = 1
		}
		if calls[0].ReportingLayer != reported || len(calls[0].Layers) != want {
			t.Errorf("reported %q: got layer %q and %v", reported, calls[0].ReportingLayer, calls[0].Layers)
		}
	}
}
