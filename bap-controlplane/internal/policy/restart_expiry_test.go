package policy

import (
	"testing"
	"time"
)

// A restart restores the stored end date of an agent approval; it does not start a new one.
func TestAgentApprovalExpiryHoldsAcrossARestart(t *testing.T) {
	s := NewStore("", "")
	if err := s.PutAgentRole(AgentRole{Name: "tester"}); err != nil {
		t.Fatal(err)
	}
	caller := RoleCaller{Name: "tester", Fingerprint: "code-v1", Host: "host-1"}
	a, err := s.RequestAgentApproval(caller, "agent.ps1")
	if err != nil {
		t.Fatal(err)
	}
	if a, err = s.DecideAgentApproval(a.ID, "approve", 1, "", false); err != nil {
		t.Fatal(err)
	}
	restart := func() *Store {
		raw, err := s.MarshalCheckpoint()
		if err != nil {
			t.Fatal(err)
		}
		r := NewStore("", "")
		if err := r.RestoreCheckpoint(raw); err != nil {
			t.Fatal(err)
		}
		return r
	}

	after := restart()
	if _, ok := after.AssumableRole(caller); !ok || !after.agentApprovals[a.ID].Until.Equal(a.Until) {
		t.Fatal("a current approval changed across a restart")
	}
	a.Until = time.Now().Add(-time.Second)
	s.agentApprovals[a.ID] = a
	if _, ok := restart().AssumableRole(caller); ok {
		t.Fatal("an ended approval came back after a restart")
	}
}
