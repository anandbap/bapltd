package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A session stopped by an administrator, one that simply ended and one that was revoked are three
// different instructions to the watcher.
func TestPulseHeartbeatTellsStopFromCloseAndRevoke(t *testing.T) {
	for reply, want := range map[string]string{
		`{"status":"closed","action":"kill"}`:       "stopped",
		`{"status":"closed","action":"terminate"}`:  "closed",
		`{"status":"revoked","action":"terminate"}`: "revoked",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(reply))
		}))
		if got, _, _ := pulseHeartbeat(srv.URL, "sess-1"); got != want {
			t.Errorf("%s: got %q, want %q", reply, got, want)
		}
		srv.Close()
	}
}
