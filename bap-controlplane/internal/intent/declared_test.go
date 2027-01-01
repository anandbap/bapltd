package intent

import (
	"testing"
	"time"
)

func declaredTask(t *testing.T) *IntentManager {
	t.Helper()
	m := NewIntentManager("declared-task-key")
	if _, err := m.AttestIntent("task", "sess", "a@corp.test", "fix staging", []string{"staging"}, []string{"read"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestUndeclaredActionRefused(t *testing.T) {
	if ok, status, _ := declaredTask(t).VerifyActionAgainstIntent("task", "patch", "staging"); ok || status != "UndeclaredAction" {
		t.Fatalf("an undeclared action: ok=%v status=%s", ok, status)
	}
}

func TestEmptyEnvironmentRefused(t *testing.T) {
	if ok, status, _ := declaredTask(t).VerifyActionAgainstIntent("task", "read", ""); ok || status != "EnvironmentDrift" {
		t.Fatalf("no environment: ok=%v status=%s", ok, status)
	}
}

func TestChangedIntentFieldsRefused(t *testing.T) {
	m := declaredTask(t)
	m.attestations["task"].PermittedActions = []string{"*"}
	if ok, status, _ := m.VerifyActionAgainstIntent("task", "drop_table", "staging"); ok || status != "SignatureMismatch" {
		t.Fatalf("a widened task: ok=%v status=%s", ok, status)
	}
}
