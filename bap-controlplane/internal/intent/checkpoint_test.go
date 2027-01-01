package intent

import (
	"testing"
	"time"
)

func TestAttestationSurvivesACheckpointWithTheSameKey(t *testing.T) {
	first := NewIntentManager("shared key")
	if _, err := first.AttestIntent("task", "session", "a@example.test", "goal", []string{"staging"}, []string{"read"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	raw, err := first.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	second := NewIntentManager("shared key")
	if err := second.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if ok, status, err := second.VerifyActionAgainstIntent("task", "read", "staging"); !ok {
		t.Fatalf("restored attestation refused: %s %v", status, err)
	}
}
