package identityd

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

// sleeper starts a process that stands for a script the agent ran.
func sleeper(t *testing.T) int {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^TestSleepingChild$")
	child.Env = append(os.Environ(), "BAP_TEST_SLEEPING_CHILD=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	return child.Process.Pid
}

// childRunFixture is a service whose agent is this test process.
func childRunFixture(t *testing.T, cp http.HandlerFunc) (*Service, *Instance) {
	t.Helper()
	if !Supported {
		t.Skip("not supported on this platform")
	}
	// The test binary starts the helper, so it would count as BAP's own client.
	old := isBAPClient
	isBAPClient = func(int) bool { return false }
	t.Cleanup(func() { isBAPClient = old })
	srv := httptest.NewServer(cp)
	t.Cleanup(srv.Close)
	_, key, _ := ed25519.GenerateKey(nil)
	svc := New(Config{ControlPlane: srv.URL, HostToken: func() (string, error) { return "host", nil }})
	agent := &Instance{ID: "agent", RootPID: os.Getpid(), key: key}
	svc.byRoot[os.Getpid()] = agent
	return svc, agent
}

func TestAScriptStartedByAnAgentIsNotTheAgent(t *testing.T) {
	var bodies []map[string]any
	svc, agent := childRunFixture(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		_, _ = w.Write([]byte(`{"instance_id":"child","assurance":"process","definition":"test"}`))
	})
	pid := sleeper(t)
	for range 2 {
		got, err := svc.childRun(agent, pid)
		if err != nil || got.ID != "child" || got.RootPID != pid || got.Parent != agent {
			t.Fatalf("%+v %v", got, err)
		}
	}
	if len(bodies) != 1 || bodies[0]["child_run"] != true || bodies[0]["parent_instance"] != "agent" || bodies[0]["parent_proof"] == "" {
		t.Fatalf("%v", bodies)
	}
	if got, err := svc.childRun(agent, os.Getpid()); err != nil || got != agent {
		t.Fatalf("the agent's own process is the agent: %+v %v", got, err)
	}
}

func TestAScriptThatCannotRegisterGetsNothing(t *testing.T) {
	svc, agent := childRunFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"no"}`, http.StatusForbidden)
	})
	pid := sleeper(t)
	if got, err := svc.childRun(agent, pid); err == nil || got != nil {
		t.Fatalf("fell back to %+v", got)
	}
	if len(svc.byRoot) != 1 {
		t.Fatal("a refused run was kept")
	}
}
