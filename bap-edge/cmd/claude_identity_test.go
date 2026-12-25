package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/identityd"
)

// The process startClaude starts in these tests: it records the identity address it was given.
func TestClaudeIdentityChild(t *testing.T) {
	if out := os.Getenv("BAP_TEST_CLAUDE_CHILD_OUT"); out != "" {
		if err := os.WriteFile(out, []byte("addr="+os.Getenv(identityd.AddrEnv)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClaudeGetsAnInstanceOfItsOwn(t *testing.T) {
	if !identityd.Supported {
		t.Skip("no identity service on this platform")
	}
	for name, c := range map[string]struct {
		status  int    // what the identity service answers
		refusal string // and why
		down    bool   // the service cannot be started
		spire   bool
		runs    bool
		named   bool // the child is told where the service is
	}{
		"registered":                  {status: 200, runs: true, named: true},
		"waiting for approval":        {status: 502, refusal: "agent approval required", runs: true},
		"control plane unreachable":   {status: 502, refusal: "connection refused", runs: true},
		"service cannot start":        {down: true, runs: true},
		"SPIRE present but no answer": {status: 200, spire: true},
	} {
		t.Run(name, func(t *testing.T) {
			var asked map[string]any
			fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&asked)
				w.WriteHeader(c.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": c.refusal, "instance_id": "inst-1", "assurance": "process"})
			}))
			defer fake.Close()
			addr := strings.TrimPrefix(fake.URL, "http://")

			old := claudeIdentityService
			defer func() { claudeIdentityService = old }()
			claudeIdentityService = func() (string, error) {
				if c.down {
					return "", errors.New("the identity service did not start")
				}
				return addr, nil
			}
			t.Setenv(identityd.AddrEnv, "")
			t.Setenv("BAP_SPIRE", "")
			t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
			if c.spire {
				t.Setenv("SPIFFE_ENDPOINT_SOCKET", "unix:///nowhere")
			}
			out := filepath.Join(t.TempDir(), "child")

			said, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
			if err != nil {
				t.Fatal(err)
			}
			defer said.Close()
			stderr := os.Stderr
			os.Stderr = said
			child, err := startClaude(func() (*exec.Cmd, error) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestClaudeIdentityChild$")
				cmd.Env = append(os.Environ(), "BAP_TEST_CLAUDE_CHILD_OUT="+out)
				return cmd, nil
			})
			os.Stderr = stderr
			line, _ := os.ReadFile(said.Name())
			// Not a terminal here, so no colour codes.
			switch want := "BAP Claude: identity inst-1 (assurance process)\n"; {
			case c.named && string(line) != want:
				t.Fatalf("said %q, want %q", line, want)
			case !c.named && c.runs && !strings.HasPrefix(string(line), "BAP Claude: NO IDENTITY, running without one: "):
				t.Fatalf("said %q", line)
			}
			if (err == nil) != c.runs {
				t.Fatalf("start: %v", err)
			}
			if !c.runs {
				if _, err := os.Stat(out); err == nil {
					t.Fatal("Claude ran although SPIRE gave no identity")
				}
				return
			}
			if err := child.Wait(); err != nil {
				t.Fatal(err)
			}
			want := "addr="
			if c.named {
				want += addr
				if asked["definition"] != "claude" || asked["pid"] != float64(child.Process.Pid) {
					t.Fatalf("registered %v for pid %d", asked, child.Process.Pid)
				}
			}
			if got, err := os.ReadFile(out); err != nil || string(got) != want {
				t.Fatalf("child saw %q, want %q (%v)", got, want, err)
			}
		})
	}
}
