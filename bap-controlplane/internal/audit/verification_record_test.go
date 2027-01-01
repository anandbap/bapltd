package audit

import "testing"

// A verification run is what the assurance page reads, so changing one has to break the chain.
func TestChangingARecordedVerificationRunBreaksTheChain(t *testing.T) {
	s := NewStore()
	if _, err := s.Ingest([]Event{{Source: AssuranceSource, Executable: "verification.run", Decision: "recorded", Reason: `{"results":[]}`}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.VerifyChain(); !ok || err != nil {
		t.Fatalf("a fresh chain: %v %v", ok, err)
	}
	s.events[0].Reason = `{"results":[{"passed":true}]}`
	s.verifiedCount, s.verifiedHash = 0, ""
	if ok, _ := s.VerifyChain(); ok {
		t.Error("a changed run still verifies")
	}
}
