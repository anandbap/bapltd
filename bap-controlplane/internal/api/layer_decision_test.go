package api

import (
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
	"bap-layers"
)

// The decision is reported by a workstation, so its text is bounded like the rest of its evidence.
func TestLayerDecisionIsBoundedOnIngest(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	long := strings.Repeat("x", 100_000)
	code, body := adminCall(s, http.MethodPost, "/api/v1/audit/ingest", []audit.Event{{EventID: "long", LayerDecision: &layers.Record{
		Level: long, Control: long, Source: long, Node: long, ExceptionID: long, Next: long}}})
	if code != http.StatusOK {
		t.Fatalf("ingest: %d %s", code, body)
	}
	for _, ev := range s.auditStore.List(0) {
		if ev.EventID != "long" {
			continue
		}
		d := ev.LayerDecision
		for _, v := range []string{d.Level, d.Control, d.Source, d.Node, d.ExceptionID, d.Next} {
			if len(v) == 0 || len(v) >= len(long) {
				t.Fatalf("a field of %d bytes was kept", len(v))
			}
		}
		return
	}
	t.Fatal("the event was not stored")
}
