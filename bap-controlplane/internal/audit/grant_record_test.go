package audit

import "testing"

func TestChangingARecordedGrantFieldBreaksTheChain(t *testing.T) {
	for name, change := range map[string]func(*Event){
		"instance": func(e *Event) { e.InstanceID = "other" },
		"lineage":  func(e *Event) { e.Lineage = []string{"other"} },
		"approval": func(e *Event) { e.ApprovalDetail = "other" },
		"version":  func(e *Event) { e.PolicyVersion = "other" },
		"expires":  func(e *Event) { e.GrantExpires = "other" },
		"uses":     func(e *Event) { e.GrantMaxUses = 99 },
		"resource": func(e *Event) { e.CanonicalResource = "/other" },
		"grant":    func(e *Event) { e.GrantID = "other" },
	} {
		s := NewStore()
		if _, err := s.Ingest([]Event{{Source: GrantSource, Executable: GrantExecutable, Decision: "ALLOW"}}); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.VerifyChain(); !ok || err != nil {
			t.Fatalf("%s: a fresh chain: %v %v", name, ok, err)
		}
		change(&s.events[0])
		s.verifiedCount, s.verifiedHash = 0, ""
		if ok, _ := s.VerifyChain(); ok {
			t.Errorf("%s: a changed record still verifies", name)
		}
	}
}
