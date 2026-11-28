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
		want         bool
	}{
		"manual check":                  {true, "broker", "", false, false},
		"execution":                     {false, "broker", "", false, true},
		"hook check":                    {true, "hook", "", false, true},
		"shim check":                    {true, "shim", "", false, true},
		"native tool check":             {true, "broker", "Write", false, true},
		"check from a recognized agent": {true, "broker", "", true, true},
	} {
		if got := recordsCaller(tc.decisionOnly, tc.layer, tc.tool, tc.recognized); got != tc.want {
			t.Errorf("%s: recordsCaller = %v, want %v", name, got, tc.want)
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
		args   func(root string) []string
		record bool
	}{
		"manual check":      {func(string) []string { return []string{"--decision-only", "git status"} }, false},
		"hook check":        {func(string) []string { return []string{"--decision-only", "--reporting-layer", "hook", "git status"} }, true},
		"native tool check": {func(root string) []string { return []string{"--decision-only", "--tool", "Read", "--target", filepath.Join(root, "schema.json")} }, true},
		"execution":         {func(string) []string { return []string{"git --version"} }, true},
	} {
		t.Run(name, func(t *testing.T) {
			if !tc.record && underAgent {
				t.Skip("run from a terminal outside any agent")
			}
			f := newRetryFixture(t)
			state.ResetForTesting()
			t.Cleanup(state.ResetForTesting)

			if sid, ok := liveAgentMarker(os.Getpid()); ok {
				t.Fatalf("caller already registered as %q", sid)
			}
			f.broker(t, "manual-test", tc.args(f.root)...)
			sid, recorded := liveAgentMarker(os.Getpid())
			if recorded != tc.record || (recorded && sid != "manual-test") {
				t.Fatalf("recorded = %v %q, want %v", recorded, sid, tc.record)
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
