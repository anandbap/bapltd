package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/session"
)

func TestStopVictimProcess(t *testing.T) {
	if os.Getenv("BAP_TEST_VICTIM") != "1" {
		t.Skip("helper process")
	}
	time.Sleep(time.Minute)
}

// A session's client PID is a number on the workstation. The control plane must not signal whatever
// has that number on its own host; it tells the workstation's watcher to do it.
func TestStopIsEnforcedByTheWorkstation(t *testing.T) {
	victim := exec.Command(os.Args[0], "-test.run=^TestStopVictimProcess$")
	victim.Env = append(os.Environ(), "BAP_TEST_VICTIM=1")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = victim.Wait(); close(exited) }()
	defer func() { _ = victim.Process.Kill(); <-exited }()

	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-stop", AppID: "claude-code", ClientPID: victim.Process.Pid}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-done", AppID: "claude-code"}); err != nil {
		t.Fatal(err)
	}

	post := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer test-admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	heartbeat := func(id string) (status, action string) {
		t.Helper()
		w := post("/api/v1/sessions/heartbeat", `{"session_id":`+strconv.Quote(id)+`}`)
		var out struct{ Status, Action string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("heartbeat %s: %d %s", id, w.Code, w.Body.String())
		}
		return out.Status, out.Action
	}

	w := post("/api/v1/control/agent/kill", `{"target":"sess-stop","action":"stop","scope":"session"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Workload process terminated") {
		t.Errorf("the control plane claimed a kill it cannot perform: %s", w.Body.String())
	}
	select {
	case <-exited:
		t.Fatal("stopping a session killed a process on the control plane's host")
	case <-time.After(2 * time.Second):
	}
	if status, action := heartbeat("sess-stop"); status != "closed" || action != "kill" {
		t.Fatalf("a stopped session must tell its watcher to kill: status=%q action=%q", status, action)
	}

	if err := s.sessionStore.End("sess-done", "Workload process exited cleanly"); err != nil {
		t.Fatal(err)
	}
	if _, action := heartbeat("sess-done"); action == "kill" {
		t.Fatal("a session that ended by itself must not order a kill")
	}
}
