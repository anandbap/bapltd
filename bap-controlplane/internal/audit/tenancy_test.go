package audit

import "testing"

func stamped(ev *Event) { ev.RealmID, ev.EnclaveID = "realm-a", "enclave-a" }

func TestAuditHashCoversEnclave(t *testing.T) {
	for name, tamper := range map[string]func(*Event){
		"enclave": func(ev *Event) { ev.EnclaveID = "enclave-b" },
		"realm":   func(ev *Event) { ev.RealmID = "realm-b" },
		"removed": func(ev *Event) { ev.RealmID, ev.EnclaveID = "", "" },
	} {
		s := NewStore()
		s.Stamp = stamped
		if _, err := s.Ingest([]Event{{EventID: "e1", FullCommand: "git push"}}); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.VerifyChain(); !ok {
			t.Fatalf("%s: %v", name, err)
		}
		tamper(&s.events[0])
		if ok, _ := s.VerifyChain(); ok {
			t.Errorf("%s: changed tenancy still verifies", name)
		}
	}
}

func TestIngestDropsSuppliedTenancy(t *testing.T) {
	s := NewStore()
	accepted, err := s.IngestAccepted([]Event{{EventID: "e1", RealmID: "forged", EnclaveID: "forged"}})
	if err != nil || len(accepted) != 1 || accepted[0].RealmID != "" || accepted[0].EnclaveID != "" {
		t.Fatalf("accepted = %+v, %v", accepted, err)
	}
}
