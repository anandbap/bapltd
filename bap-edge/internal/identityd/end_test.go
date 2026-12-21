package identityd

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// An agent that exits is ended on the control plane, once, and not before its subagent has exited.
func TestAnExitedAgentIsEnded(t *testing.T) {
	old := procStart
	defer func() { procStart = old }()
	childStarted := "s"
	procStart = func(pid int) (string, error) {
		if pid == os.Getppid() {
			return childStarted, nil
		}
		return "now", nil
	}

	var ended []string
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID string `json:"instance_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path == "/api/v1/instances/end" && r.Header.Get("DPoP") != "" {
			ended = append(ended, body.ID)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer cp.Close()

	_, key, _ := ed25519.GenerateKey(nil)
	svc := New(Config{ControlPlane: cp.URL, HostToken: func() (string, error) { return "host", nil }})
	parent := &Instance{ID: "parent", RootPID: os.Getpid(), started: "before", key: key}
	child := &Instance{ID: "child", RootPID: os.Getppid(), started: "s", key: key, Parent: parent}
	svc.byRoot[parent.RootPID] = parent
	svc.byRoot[child.RootPID] = child

	svc.Sweep()
	if len(ended) != 0 {
		t.Fatalf("ended while the subagent was running: %v", ended)
	}
	childStarted = "reused"
	svc.Sweep()
	svc.Sweep() // nothing is told twice
	if len(ended) != 2 {
		t.Errorf("ended = %v, want the subagent and the parent once each", ended)
	}
}

func TestAWorkloadRuleNeverMatchesAnInterpreter(t *testing.T) {
	att := ProcessAttestation{Executable: "/usr/bin/python3.12", BinarySHA256: "ab"}
	if (WorkloadRule{Definition: "w", BinarySHA256: "ab"}).matches(att) {
		t.Error("a rule on an interpreter matched every script it runs")
	}
	att.Executable = "/opt/agent"
	if !(WorkloadRule{Definition: "w", BinarySHA256: "ab"}).matches(att) {
		t.Error("a rule on a program no longer matches it")
	}
}
