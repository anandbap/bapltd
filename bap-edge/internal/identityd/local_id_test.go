package identityd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A restricted run's local ID goes with its request, and the refusal comes back without an instance.
func TestALocalIDIsSentAndEarnsNoInstance(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	var sent map[string]any
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&sent)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"agent approval required","decision":"pending","request_id":"agent-1"}`)
	}))
	defer cp.Close()
	svc := New(Config{ControlPlane: cp.URL, HostToken: func() (string, error) { return "host-token", nil }})
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	child := exec.Command(os.Args[0], "-test.run=^TestSleepingChild$")
	kept, _, _ := AgentEnv(os.Environ(), nil)
	child.Env = append(kept, "BAP_TEST_SLEEPING_CHILD=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	body := fmt.Sprintf(`{"definition":"tool","pid":%d,"request_approval":true,"local_id":"local:h/tool/1"}`, child.Process.Pid)
	resp, err := http.Post(srv.URL+"/v1/start", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&got)

	if sent["local_id"] != "local:h/tool/1" || sent["request_approval"] != true {
		t.Fatalf("sent: %v", sent)
	}
	if resp.StatusCode != http.StatusForbidden || got["decision"] != DecisionPending || got["request_id"] != "agent-1" || got["instance_id"] != nil {
		t.Fatalf("answer: %d %v", resp.StatusCode, got)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.byRoot) != 0 {
		t.Fatalf("a refused program has an instance: %v", svc.byRoot)
	}
}
