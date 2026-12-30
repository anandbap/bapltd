package cmd

import (
	"encoding/json"
	"io"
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

func TestWorkstationCannotChangePolicyAndNeedsNoAdminToken(t *testing.T) {
	t.Setenv("BAP_ADMIN_TOKEN", "")
	for _, args := range [][]string{{"set", "git-push", "allow"}, {"preset", "push-only"}, {"reset"}, {"allow", "git-push"}, {"suggest"}} {
		err := RunPolicy(args)
		if err == nil || !strings.Contains(err.Error(), "owned by the control plane") {
			t.Errorf("%v must be refused as a control plane matter, got %v", args, err)
		}
	}
	// reading needs no administrator credential and makes no admin call
	if err := RunPolicy([]string{"show"}); err != nil {
		t.Fatalf("show must work without any credential: %v", err)
	}
}

func TestPolicyShowListsEveryControlWithItsLevel(t *testing.T) {
	out := captureStdout(t, func() {
		if err := RunPolicy([]string{"show", "--json"}); err != nil {
			t.Fatal(err)
		}
	})
	var got struct {
		Controls []struct{ ID, Level, Source string }
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	levels := map[string]string{}
	for _, c := range got.Controls {
		levels[c.ID] = c.Level
	}
	for id, want := range map[string]string{"inspect": "allow", "git-push": "typed", "installers": "deny", "floor.credentials": "deny"} {
		if levels[id] != want {
			t.Errorf("%s: %q, want %q (%s)", id, levels[id], want, out)
		}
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

func TestPolicyWhatIfSaysWhatDecidesEachEffect(t *testing.T) {
	underBaseline(t, nil)
	out := captureStdout(t, func() {
		if err := RunPolicy([]string{"what-if", "--json", "--shell", "bash", "git checkout main && git push origin main"}); err != nil {
			t.Fatal(err)
		}
	})
	var got struct {
		Outcome string
		Rows    []struct{ Action, Level, Control, Source, Next string }
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pushed := false
	for _, r := range got.Rows {
		if r.Control == "git-push" {
			pushed = r.Level == "typed" && r.Source == "realm" && r.Next != ""
		}
	}
	if got.Outcome != "needs-approval" || !pushed {
		t.Fatalf("%s", out)
	}

	text := captureStdout(t, func() {
		if err := RunPolicy([]string{"what-if", "git push origin main"}); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{"git-push", "typed", "realm", "a person can approve it"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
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

// Enrolling, re-enrolling, signing out and the administrator's managed settings decide which control
// plane governs the machine, so an agent must never be the one running them.
func TestEnrollmentCommandsAreHumanOnly(t *testing.T) {
	for _, c := range []string{
		"bapedge login --server https://cp.example.com",
		"bapedge register --code abc",
		"bapedge logout",
		`C:\bin\bapedge.exe managed install`,
		"bap login",
	} {
		if _, human := authz.HumanOnlyBAPCommand(c); !human {
			t.Errorf("%q must be human-only", c)
		}
	}
	for _, c := range []string{"bapedge status", "bapedge history", "git log --oneline"} {
		if _, human := authz.HumanOnlyBAPCommand(c); human {
			t.Errorf("%q must stay available to agents", c)
		}
	}
}

func TestControlPlaneCLIIsHumanOnlyToo(t *testing.T) {
	for _, c := range []string{"bapcontrolplane policy set git-push allow", `C:\bin\bapcontrolplane.exe policy preset developer`, "bap-controlplane policy reset"} {
		if _, human := authz.HumanOnlyBAPCommand(c); !human {
			t.Errorf("%q must be human-only", c)
		}
	}
	if _, human := authz.HumanOnlyBAPCommand("bapcontrolplane policy show"); human {
		t.Error("show is read-only")
	}
}
