package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

func TestHumanOnlyPolicyChanges(t *testing.T) {
	for _, c := range []string{
		"bapedge policy set git-push allow", "bapedge.exe policy preset developer", "bap policy reset",
		"bapedge policy allow git-push", `"C:\Program Files\BAP\bapedge.exe" policy set interpreters allow`,
	} {
		if _, human := authz.HumanOnlyBAPCommand(c); !human {
			t.Errorf("%q must be human-only", c)
		}
	}
	for _, c := range []string{"bapedge policy show", "bapedge policy test \"git push\"", "bapedge policy"} {
		if _, human := authz.HumanOnlyBAPCommand(c); human {
			t.Errorf("%q is read-only and must stay available to the agent", c)
		}
	}
}

func TestPolicyChangeRefusedInsideAnAgentSession(t *testing.T) {
	t.Setenv("BAP_IN_BROKER", "1")
	t.Setenv("BAP_ADMIN_TOKEN", "x")
	for _, args := range [][]string{{"set", "git-push", "allow"}, {"preset", "push-only"}, {"reset"}} {
		if err := RunPolicy(args); err == nil || !strings.Contains(err.Error(), "human-operator") {
			t.Errorf("%v must be refused for an agent, got %v", args, err)
		}
	}
}

func TestPolicyCommandsTalkToTheControlPlane(t *testing.T) {
	var gotAuth string
	var gotBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			gotBodies = append(gotBodies, string(b))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"version": 7, "permission_tiers": map[string]string{"git-push": "approve"}})
	}))
	defer srv.Close()
	t.Setenv("BAP_IN_BROKER", "")
	t.Setenv("BAP_ADMIN_TOKEN", "")

	if err := RunPolicy([]string{"set", "git-push", "allow", "--server", srv.URL}); err == nil {
		t.Fatal("changing the policy without the administrator token must fail")
	}
	for _, args := range [][]string{
		{"set", "git-push", "ALLOW", "--server", srv.URL, "--admin-token", "tok"},
		{"allow", "interpreters", "--server", srv.URL, "--admin-token", "tok"},
		{"preset", "push-only", "--server", srv.URL, "--admin-token", "tok"},
		{"reset", "--server", srv.URL, "--admin-token", "tok"},
	} {
		if err := RunPolicy(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if gotAuth != "Bearer tok" {
		t.Fatalf("admin token must be sent as a bearer credential, got %q", gotAuth)
	}
	want := []string{`"permission_tier":{"id":"git-push","tier":"allow"}`, `"permission_tier":{"id":"interpreters","tier":"allow"}`, `"permission_preset":"push-only"`, `"permission_reset":true`}
	for i, w := range want {
		if i >= len(gotBodies) || !strings.Contains(gotBodies[i], w) {
			t.Errorf("request %d: want %s in %v", i, w, gotBodies)
		}
	}
	if err := RunPolicy([]string{"set", "git-push", "--server", srv.URL, "--admin-token", "tok"}); err == nil {
		t.Fatal("a missing tier must be a usage error")
	}
}

func TestPolicyTestExplainsAShellChain(t *testing.T) {
	out := captureStdout(t, func() {
		if err := RunPolicy([]string{"test", "git checkout main && git push origin main"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "ALLOW") || !strings.Contains(out, "APPROVE") || !strings.Contains(out, "approve-git-push") {
		t.Fatalf("the chain must show checkout allowed and push gated by its rule:\n%s", out)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b)
}
