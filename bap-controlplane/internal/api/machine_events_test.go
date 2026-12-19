package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/internal/syncstate"
)

func TestMachineEventsAreAdminOnlyAndShowCheckIns(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	if w := call(s, http.MethodGet, "/api/v1/admin/events", nil, mine); w.Code != 401 && w.Code != 403 {
		t.Fatalf("a workstation read the fleet's events: %d", w.Code)
	}
	syncDirective(t, s, mine, syncstate.Manifest{Unsent: 3})
	w := call(s, http.MethodGet, "/api/v1/admin/events", nil, map[string]string{"X-BAP-Admin-Token": "admin-secret-test"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"kind":"check_in"`) || strings.Contains(w.Body.String(), token) {
		t.Fatalf("events: %d %s", w.Code, w.Body.String())
	}
}

func TestEventLogCollapsesRepeatsAndCapsEachKind(t *testing.T) {
	var l eventLog
	l.add("register", "m1", "registered")
	for i := 0; i < 3; i++ {
		l.add("heartbeat", "m1", "session a")
	}
	for i := 0; i < eventsPerKind+10; i++ {
		l.add("heartbeat", "m1", fmt.Sprintf("session %d", i))
	}
	got := l.snapshot()
	if len(got) != eventsPerKind+1 {
		t.Fatalf("want %d events, got %d", eventsPerKind+1, len(got))
	}
	registered := false
	for _, e := range got {
		registered = registered || e.Kind == "register"
	}
	if !registered {
		t.Fatal("heartbeats pushed out the registration")
	}

	var c eventLog
	c.add("heartbeat", "m1", "session a")
	c.add("heartbeat", "m1", "session a")
	if got := c.snapshot(); len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("want one row counted twice, got %+v", got)
	}
}
