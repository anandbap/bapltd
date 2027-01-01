package audit

import "testing"

// The call view reads these fields off a gateway's event, so the chain has to cover them.
func TestTheChainCoversWhatACallReadsFromAGatewayEvent(t *testing.T) {
	for name, change := range map[string]func(*Event){
		"status":   func(e *Event) { e.ExitCode = 500 },
		"grant":    func(e *Event) { e.GrantID = "other" },
		"resource": func(e *Event) { e.CanonicalResource = "/other" },
		"reason":   func(e *Event) { e.Reason = "other" },
	} {
		s := NewStore()
		if _, err := s.Ingest([]Event{{Source: "bap-gateway-pep", Executable: "GET /a", Decision: "ALLOW", GrantID: "g", CanonicalResource: "/a", ExitCode: 200}}); err != nil {
			t.Fatal(err)
		}
		change(&s.events[0])
		if ok, _ := s.VerifyChain(); ok {
			t.Errorf("%s changed and the chain still verified", name)
		}
	}
}
