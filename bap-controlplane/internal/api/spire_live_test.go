package api

// These run inside perf/spire's agent container, against its real SPIRE. run.sh sets the environment.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
)

const spireWorkload = "spiffe://spire.test/ns/ci/sa/payments-worker"

// needSPIRE returns the environment value, and skips or (in CI) fails without it.
func needSPIRE(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		if os.Getenv("BAP_REQUIRE_SPIRE") == "1" {
			t.Fatalf("BAP_REQUIRE_SPIRE=1 but %s is not set", name)
		}
		t.Skip("no SPIRE; run perf/spire/run.sh")
	}
	return v
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !ok(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

// A JWT key SPIRE rotates to is accepted by the same running server.
func TestSPIRELiveRotation(t *testing.T) {
	socket, before := needSPIRE(t, "SPIFFE_ENDPOINT_SOCKET"), needSPIRE(t, "BAP_SPIRE_SVID")
	rotated := needSPIRE(t, "BAP_SPIRE_ROTATED_FILE")
	t.Setenv("BAP_SPIFFE_GRANT_IDS", spireWorkload)
	s := durableFixture(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	approveFederated(t, s, spireWorkload)
	go s.FollowSPIREBundles(ctx, socket, time.Second)
	eventually(t, "the first SVID to be accepted", func() bool { return exchangeSVID(t, s, before).Code == http.StatusOK })

	fmt.Println("READY") // run.sh rotates the key now
	var after string
	eventually(t, "an SVID signed after the rotation", func() bool {
		raw, _ := os.ReadFile(rotated)
		after = strings.TrimSpace(string(raw))
		return after != ""
	})
	kid := func(token string) string {
		parsed, err := jose.Parse(token)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.HeaderString("kid")
	}
	if kid(after) == kid(before) {
		t.Fatalf("SPIRE did not change its signing key (kid %s)", kid(after))
	}
	eventually(t, "the new key to be accepted", func() bool { return exchangeSVID(t, s, after).Code == http.StatusOK })
}

// bapedge launches an agent, and the control plane registers it on the strength of SPIRE's identity.
func TestSPIRELiveLaunch(t *testing.T) {
	socket, edge := needSPIRE(t, "SPIFFE_ENDPOINT_SOCKET"), needSPIRE(t, "BAP_SPIRE_EDGE")
	t.Setenv("BAP_SPIRE_AGENTS", `{"`+spireWorkload+`":"billing"}`)
	s := durableFixture(t, t.TempDir())
	hostToken, _ := enroll(t, s, "workstation", "node-1", "asset")
	if err := s.refreshSPIREBundles(context.Background(), socket); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "localhost:8080") // the issuer the SVIDs name
	if err != nil {
		t.Fatal(err)
	}
	cp := &http.Server{Handler: s.Handler()}
	go cp.Serve(ln)
	defer cp.Close()

	dir := t.TempDir()
	creds, addrFile := filepath.Join(dir, "creds.json"), filepath.Join(dir, "addr")
	raw, _ := json.Marshal(map[string]string{"session_token": hostToken})
	if err := os.WriteFile(creds, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "HOME="+dir, "BAP_CONTROL_PLANE_URL=http://localhost:8080")
	service := exec.Command(edge, "identity", "serve", "--controlplane", "http://localhost:8080",
		"--credentials", creds, "--addr-file", addrFile)
	service.Env, service.Stdout, service.Stderr = env, os.Stdout, os.Stderr
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Process.Kill(); _ = service.Wait() }()
	var addr string
	eventually(t, "the identity service", func() bool {
		b, _ := os.ReadFile(addrFile)
		addr = strings.TrimSpace(string(b))
		return addr != ""
	})

	// The agent is a copy of bapedge under another name (run.sh makes it), asking who it is: bapedge
	// itself can never be approved. A copy needs no shell, which this container does not have.
	agent := filepath.Join(filepath.Dir(edge), "billing-agent")
	launch := func(spire string) *exec.Cmd {
		run := exec.Command(edge, "identity", "run", "--addr", addr, "--definition", "billing", "--", agent, "identity", "whoami", "--wait", "10s")
		run.Env = append(env, "BAP_SPIRE="+spire)
		run.Stderr = os.Stderr
		return run
	}
	// A native program cannot ask for approval: the launch is refused until an admin adds its fingerprint.
	if out, err := launch("off").Output(); err == nil {
		t.Fatalf("an unapproved agent was started: %s", out)
	}
	show := exec.Command(edge, "identity", "fingerprint", agent)
	show.Env, show.Stderr = env, os.Stderr
	out, err := show.Output()
	_, fingerprint, _ := strings.Cut(string(out), "fingerprint: ")
	if fingerprint = strings.TrimSpace(fingerprint); err != nil || fingerprint == "" {
		t.Fatalf("no fingerprint for %s: %v %s", agent, err, out)
	}
	approveProgram(t, s, "billing", fingerprint)
	for spire, want := range map[string]string{"on": "attested", "off": "process"} {
		out, err := launch(spire).Output()
		var who struct {
			Assurance string `json:"assurance"`
		}
		if err != nil || json.Unmarshal(out, &who) != nil || who.Assurance != want {
			t.Fatalf("SPIRE %s: assurance %q, want %q (%v) %s", spire, who.Assurance, want, err, out)
		}
	}
}
