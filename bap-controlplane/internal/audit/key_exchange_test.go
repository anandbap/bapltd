package audit

import (
	"encoding/json"
	"testing"
)

func TestKeyExchangeIsHashedAndSurvivesRestore(t *testing.T) {
	s := NewStore()
	if _, err := s.Ingest([]Event{{EventID: "plain"}, {EventID: "tls", ReportingLayer: "gateway", KeyExchange: "X25519MLKEM768"}}); err != nil {
		t.Fatal(err)
	}
	stored := s.List(0)
	if stored[0].HashVersion != 2 || stored[1].HashVersion != 6 {
		t.Fatalf("hash versions: %d %d", stored[0].HashVersion, stored[1].HashVersion)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	var restored []Event
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	reloaded := NewStore()
	if err := reloaded.RestoreCheckpoint(restored); err != nil {
		t.Fatal(err)
	}
	if valid, err := reloaded.VerifyChain(); !valid {
		t.Fatal(err)
	}
	reloaded.events[1].KeyExchange = "X25519"
	if valid, _ := reloaded.VerifyChain(); valid {
		t.Fatal("an altered key exchange passed verification")
	}
}
