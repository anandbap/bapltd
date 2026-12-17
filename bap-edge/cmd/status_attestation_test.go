package cmd

import (
	"strings"
	"testing"
	"time"

	"bap-edge/internal/audit"
)

func TestC5ShowsTheControlPlanesVerdictNotAssumedEvidence(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	stamp := now.Add(-3 * time.Minute).Format(time.RFC3339)
	c5 := func(a *audit.Attestation) string {
		lines := controlLinesWith(evidenceReport{Controls: map[int]evidenceSeen{}}, a, now)
		if len(lines) != 5 {
			t.Fatalf("want 5 control lines, got %d", len(lines))
		}
		return lines[4]
	}

	if got := c5(nil); !strings.Contains(got, "NOT_OBSERVED") {
		t.Errorf("no verdict received must say NOT_OBSERVED: %q", got)
	}
	if got := c5(&audit.Attestation{Decision: "passed", CheckedAt: stamp}); !strings.Contains(got, "OBSERVED") || strings.Contains(got, "NOT_OBSERVED") || !strings.Contains(got, "3m0s ago") {
		t.Errorf("a passed verdict must show OBSERVED with its age: %q", got)
	}
	if got := c5(&audit.Attestation{Decision: "rejected", Reason: "hash mismatch", CheckedAt: stamp}); !strings.Contains(got, "REJECTED") || !strings.Contains(got, "hash mismatch") {
		t.Errorf("a rejection must be loud and say why: %q", got)
	}
	if got := c5(&audit.Attestation{Decision: "unknown", Reason: "not registered", CheckedAt: stamp}); !strings.Contains(got, "UNKNOWN") || strings.Contains(got, "OBSERVED     -") {
		t.Errorf("an unknown verdict must not read as observed: %q", got)
	}
}

// Layer-5 evidence in the ledger still wins over the saved verdict: the ledger is the primary record.
func TestC5PrefersLedgerEvidence(t *testing.T) {
	rep := evidenceReport{Controls: map[int]evidenceSeen{5: {Count: 2}}}
	lines := controlLinesWith(rep, &audit.Attestation{Decision: "rejected", Reason: "x"}, time.Now())
	if !strings.Contains(lines[4], "2 event(s)") {
		t.Errorf("ledger evidence must be shown as it is: %q", lines[4])
	}
}
