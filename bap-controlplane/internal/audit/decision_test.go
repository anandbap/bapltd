package audit

import (
	"testing"

	"bap-layers"
)

func decided() *layers.Record {
	return &layers.Record{Level: "deny", Control: "git-push", Source: "exception", Node: "r", Version: 3, ExceptionID: "exception-7", Next: "ask"}
}

func TestAuditHashCoversLayerDecision(t *testing.T) {
	for name, tamper := range map[string]func(*Event){
		"level":     func(ev *Event) { ev.LayerDecision.Level = "allow" },
		"control":   func(ev *Event) { ev.LayerDecision.Control = "git-local" },
		"source":    func(ev *Event) { ev.LayerDecision.Source = "realm" },
		"node":      func(ev *Event) { ev.LayerDecision.Node = "e" },
		"version":   func(ev *Event) { ev.LayerDecision.Version = 4 },
		"exception": func(ev *Event) { ev.LayerDecision.ExceptionID = "" },
		"next":      func(ev *Event) { ev.LayerDecision.Next = "" },
		"removed":   func(ev *Event) { ev.LayerDecision = nil },
	} {
		s := NewStore()
		sent := decided()
		accepted, err := s.IngestAccepted([]Event{{EventID: "e1", LayerDecision: sent}})
		if err != nil || len(accepted) != 1 || accepted[0].HashVersion != 8 {
			t.Fatalf("%s: %+v, %v", name, accepted, err)
		}
		// The store keeps its own copy.
		sent.Level, accepted[0].LayerDecision.Level = "allow", "allow"
		if ok, err := s.VerifyChain(); !ok {
			t.Fatalf("%s: %v", name, err)
		}
		tamper(&s.events[0])
		if ok, _ := s.VerifyChain(); ok {
			t.Errorf("%s: changed decision still verifies", name)
		}
	}
}
