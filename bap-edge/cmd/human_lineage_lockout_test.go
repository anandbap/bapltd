package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/state"
)

func TestRecordsCaller(t *testing.T) {
	for name, tc := range map[string]struct {
		decisionOnly bool
		layer, tool  string
		recognized   bool
		atConsole    bool
		want         bool
	}{
		"manual check":                  {true, "broker", "", false, false, false},
		"captured execution":            {false, "broker", "", false, false, true},
		"execution typed by a person":   {false, "broker", "", false, true, false},
		"recognized agent at a console": {false, "broker", "", true, true, true},
		"hook at a console":             {false, "hook", "", false, true, true},
		"native tool at a console":      {false, "broker", "Write", false, true, true},
		"hook check":                    {true, "hook", "", false, false, true},
		"shim check":                    {true, "shim", "", false, false, true},
		"native tool check":             {true, "broker", "Write", false, false, true},
		"check from a recognized agent": {true, "broker", "", true, false, true},
	} {
		if got := recordsCaller(tc.decisionOnly, tc.layer, tc.tool, tc.recognized, tc.atConsole); got != tc.want {
			t.Errorf("%s: recordsCaller = %v, want %v", name, got, tc.want)
		}
	}
}

// Agent harnesses attach the null device and pipes. Neither may count as a person's console.
func TestNullDeviceAndPipeAreNotAConsole(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	for _, f := range []*os.File{null, read, write} {
		if isConsole(f) {
			t.Errorf("%s counted as a console", f.Name())
		}
	}
}

// The test process stands in for the shell that runs bapedge.
func TestWhichEvaluationsRecordTheirCaller(t *testing.T) {
	processes, err := listAgentProcesses()
	if err != nil {
		t.Fatal(err)
	}
	// Under a recognized agent every call is recorded, so "manual check" cannot be exercised.
	_, underAgent := observedCaller(os.Getppid(), processes)

	for name, tc := range map[string]struct {
		args      func(root string) []string
		atConsole bool
		record    bool
	}{
		"manual check": {func(string) []string { return []string{"--decision-only", "git status"} }, false, false},
		"hook check":   {func(string) []string { return []string{"--decision-only", "--reporting-layer", "hook", "git status"} }, false, true},
		"native tool check": {func(root string) []string {
			return []string{"--decision-only", "--tool", "Read", "--target", filepath.Join(root, "schema.json")}
		}, false, true},
		"captured execution":          {func(string) []string { return []string{"git --version"} }, false, true},
		"execution typed by a person": {func(string) []string { return []string{"git --version"} }, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			if !tc.record && underAgent {
				t.Skip("run from a terminal outside any agent")
			}
			if tc.atConsole {
				t.Setenv("BAP_TEST_AT_CONSOLE", "1")
			} else {
				t.Setenv("BAP_TEST_AT_CONSOLE", "")
			}
			f := newRetryFixture(t)
			state.ResetForTesting()
			t.Cleanup(state.ResetForTesting)

			if sid, ok := liveAgentMarker(os.Getpid()); ok {
				t.Fatalf("caller already registered as %q", sid)
			}
			// Test first registration. An explicit broker claim requires an existing owner.
			const session = "00000000-0000-4000-8000-000000000001"
			t.Setenv("CLAUDE_CODE_SESSION_ID", session)
			resp := f.runBroker(t, "", tc.args(f.root)...)
			sid, recorded := liveAgentMarker(os.Getpid())
			// Run from inside an agent, the broker names the session after the agent it sees.
			wrongSession := recorded && sid != session && !(underAgent && strings.HasPrefix(sid, "observed-"))
			if recorded != tc.record || wrongSession {
				t.Fatalf("recorded = %v %q, want %v for %q, broker reason = %q", recorded, sid, tc.record, session, resp.Reason)
			}
		})
	}
}

func TestLineageRefusalSaysHowToRecover(t *testing.T) {
	withLineage(t, "manual-test", true)
	t.Setenv("BAP_IN_BROKER", "")
	err := refuseAgentContext("approving requests")
	if err == nil {
		t.Fatal("a registered agent lineage was not refused")
	}
	for _, want := range []string{`descends from agent session "manual-test"`, "bapedge exec", "Close that terminal"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
}
