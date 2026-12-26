package api

import (
	"testing"

	"bap-controlplane/internal/audit"
)

// A command waiting for a person did not run, so it is not a failed execution.
func TestWaitingForAPersonIsNotAFailedExecution(t *testing.T) {
	for _, decision := range []string{"handed_off", "pending_approval"} {
		if isFailedExec(audit.Event{Decision: decision, ExitCode: 1}) {
			t.Errorf("%s was counted as a failed execution", decision)
		}
	}
}
