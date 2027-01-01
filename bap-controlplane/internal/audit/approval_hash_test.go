package audit

import "testing"

// How an action was approved cannot be changed afterwards without breaking the chain (backlog B15).
func TestApprovalFieldsAreHashed(t *testing.T) {
	s := NewStore()
	accepted, err := s.IngestAccepted([]Event{{EventID: "a", Decision: "allow", PolicyDecision: "approval_required", Approval: "human", ApprovalDetail: "by=anne"}})
	if err != nil || len(accepted) != 1 || accepted[0].HashVersion != 10 {
		t.Fatalf("%v %+v", err, accepted)
	}
	for name, change := range map[string]func(*Event){
		"policy decision": func(e *Event) { e.PolicyDecision = "allow" },
		"approval":        func(e *Event) { e.Approval = "auto_approve" },
		"detail":          func(e *Event) { e.ApprovalDetail = "by=mallory" },
	} {
		changed := accepted[0]
		change(&changed)
		if computeEventHash(changed) == accepted[0].EventHash {
			t.Errorf("the %s is not covered by the hash", name)
		}
	}
}
