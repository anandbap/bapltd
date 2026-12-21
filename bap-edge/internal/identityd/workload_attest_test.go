package identityd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSelectorWorkloadAttestationAndSVID(t *testing.T) {
	att, err := AttestProcess(os.Getpid())
	if err != nil {
		t.Fatalf("AttestProcess(self): %v", err)
	}
	if att.Executable == "" || len(att.BinarySHA256) != 64 {
		t.Fatalf("unexpected attestation: %+v", att)
	}

	var gotInstanceReg, gotSVIDReq bool
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/instances/register":
			gotInstanceReg = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"instance_id": "spiffe://bap.internal/role/worker/session/deadbeef",
				"assurance":   "process",
				"definition":  "assigned-by-admin",
			})
		case "/api/v1/svid/jwt":
			gotSVIDReq = true
			var body struct {
				Audience   []string `json:"audience"`
				InstanceID string   `json:"instance_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.InstanceID != "spiffe://bap.internal/role/worker/session/deadbeef" {
				http.Error(w, "wrong instance_id", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"svid":        "eyJ.test.svid",
				"spiffe_id":   body.InstanceID,
				"instance_id": body.InstanceID,
				"assurance":   "process",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cp.Close()

	svc := New(Config{
		ControlPlane: cp.URL,
		HostToken:    func() (string, error) { return "host-token", nil },
		Workloads: []WorkloadRule{{
			Definition:   "worker",
			BinaryPath:   att.Executable,
			BinarySHA256: att.BinarySHA256,
		}},
	})
	// Start the loopback TCP server so CallerPID attributes this test process.
	_, pubKey, _ := ed25519.GenerateKey(rand.Reader)
	_ = pubKey

	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	// Point HTTP client at the loopback test server.
	addr := strings.TrimPrefix(srv.URL, "http://")
	who, err := Do(addr, "/v1/whoami", nil)
	if err != nil {
		t.Fatalf("/v1/whoami via selector attestation failed: %v", err)
	}
	if !gotInstanceReg {
		t.Fatal("expected control plane /api/v1/instances/register call")
	}
	if !strings.Contains(string(who), `"definition":"assigned-by-admin"`) {
		t.Fatalf("unexpected whoami response: %s", who)
	}

	svidResp, err := Do(addr, "/v1/svid", map[string]any{"audience": []string{"https://llm.internal"}})
	if err != nil {
		t.Fatalf("/v1/svid failed: %v", err)
	}
	if !gotSVIDReq || !strings.Contains(string(svidResp), `"svid":"eyJ.test.svid"`) {
		t.Fatalf("unexpected svid response: %s", svidResp)
	}
}
