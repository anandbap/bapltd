package identityd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The launcher's SPIRE evidence reaches the control plane with a new agent, never with a subagent.
func TestSPIREEvidenceIsForwardedOnStartOnly(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	var sent []map[string]any
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		sent = append(sent, body)
		fmt.Fprintf(w, `{"instance_id":"i-%d","assurance":"process"}`, len(sent))
	}))
	defer cp.Close()
	svc := New(Config{ControlPlane: cp.URL, HostToken: func() (string, error) { return "host-token", nil }})
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	call := func(path string) {
		child := exec.Command(os.Args[0], "-test.run=^TestSleepingChild$")
		kept, _, _ := AgentEnv(os.Environ(), nil)
		child.Env = append(kept, "BAP_TEST_SLEEPING_CHILD=1")
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		body := fmt.Sprintf(`{"definition":"billing","pid":%d,"spire_jwt_svid":"the.jwt.svid"}`, child.Process.Pid)
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}

	call("/v1/start")
	// This process now belongs to an instance, so that it may start a subagent.
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.byRoot[os.Getpid()] = &Instance{ID: "parent", RootPID: os.Getpid(), key: key}
	svc.mu.Unlock()
	call("/v1/spawn")

	if len(sent) != 2 || sent[0]["spire_jwt_svid"] != "the.jwt.svid" || sent[1]["spire_jwt_svid"] != nil {
		t.Fatalf("registrations: %v", sent)
	}
}
