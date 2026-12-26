package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"bap-edge/internal/identityd"
)

func TestRestrictedSandboxHoldsEveryLimit(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("restricted runs are Windows only")
	}
	t.Setenv("BAP_GATEWAY_URL", "http://127.0.0.1:8081")
	ws := t.TempDir()
	o, err := restrictedOptions("claude", `C:\tools\claude.exe`, []string{"--allow", "evil.example"}, "local:h/claude/1", ws)
	if err != nil {
		t.Fatal(err)
	}
	if !o.noChildren {
		t.Error("may start programs")
	}
	if o.gateway != "" || len(o.profile.ReadOnly) != 0 || o.localID != "local:h/claude/1" {
		t.Errorf("gateway %q, extra folders %v, id %q", o.gateway, o.profile.ReadOnly, o.localID)
	}
	if got := len(o.profile.EgressAllow); got != len(defaultSandboxHosts["claude"]) {
		t.Errorf("hosts: %v", o.profile.EgressAllow)
	}
	if n := len(o.command); n < 2 || o.command[n-2] != "--permission-mode" || o.command[n-1] != "default" || !slices.Contains(o.command, "evil.example") {
		t.Errorf("command: %v", o.command)
	}
	if !slices.Contains(o.command, `{"disableAllHooks":true}`) || !slices.Contains(o.command, "Bash,PowerShell,Glob,Grep") {
		t.Errorf("hooks or process tools left on: %v", o.command)
	}
	other, err := restrictedOptions("notepad", `C:\tools\notepad.exe`, nil, "local:h/notepad/1", ws)
	if err != nil || len(other.profile.EgressAllow) != 0 {
		t.Errorf("an unknown program reached the network: %v %v", other.profile.EgressAllow, err)
	}
}

func TestLocalIDIsNeverASPIFFEID(t *testing.T) {
	id, err := newLocalID("claude")
	if err != nil || !strings.HasPrefix(id, "local:") || strings.Contains(id, "spiffe") {
		t.Fatalf("%q, %v", id, err)
	}
}

func TestUnapprovedProgramAsksOnlyWhenAllowed(t *testing.T) {
	if !identityd.Supported {
		t.Skip("no identity service on this platform")
	}
	var asked []bool
	sentID := ""
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		filed := body["request_approval"] == true
		asked = append(asked, filed)
		if filed {
			sentID, _ = body["local_id"].(string)
		}
		w.WriteHeader(http.StatusForbidden)
		decision := "unknown"
		if filed {
			decision = "pending"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "agent approval required", "decision": decision})
	}))
	defer fake.Close()
	oldService, oldPrompt, oldRun := claudeIdentityService, canPrompt, restrictedRun
	defer func() { claudeIdentityService, canPrompt, restrictedRun = oldService, oldPrompt, oldRun }()
	claudeIdentityService = func() (string, error) { return strings.TrimPrefix(fake.URL, "http://"), nil }
	canPrompt = func() bool { return false }
	ran := ""
	restrictedRun = func(u *unapproved, _ []string, localID string) error { ran = u.program + " " + localID; return nil }
	t.Setenv("BAP_SPIRE", "")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")

	program := os.Args[0]
	err := runGoverned(program, []string{"-test.run=^$"}, false)
	if err == nil || !strings.Contains(err.Error(), "--request-registration") || ran != "" || slices.Contains(asked, true) {
		t.Fatalf("no terminal: err %v, ran %q, requests %v", err, ran, asked)
	}
	asked = nil
	if err := runGoverned(program, []string{"-test.run=^$"}, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []bool{false, true}) || !strings.Contains(ran, "local:") {
		t.Fatalf("with the flag: requests %v, ran %q", asked, ran)
	}
	if sentID == "" || !strings.HasSuffix(ran, " "+sentID) {
		t.Fatalf("the admin was told %q, but the run was %q", sentID, ran)
	}
}

func TestOnlyAPendingProgramRunsRestrictedWithoutAsking(t *testing.T) {
	oldRun := restrictedRun
	defer func() { restrictedRun = oldRun }()
	var ran []string
	restrictedRun = func(_ *unapproved, _ []string, localID string) error { ran = append(ran, localID); return nil }
	run := func(decision string) error {
		return runUnapproved(&unapproved{definition: "tool", program: "tool.exe", refusal: &identityd.Refusal{Decision: decision, Message: decision}}, nil, false)
	}

	if err := run(identityd.DecisionNotAdded); err != nil || len(ran) != 1 {
		t.Fatalf("a program that was not added runs restricted: %v %v", err, ran)
	}
	ran = nil
	for _, decision := range []string{identityd.DecisionBlocked, ""} {
		if err := run(decision); err == nil || len(ran) != 0 {
			t.Fatalf("decision %q: err %v, ran %v", decision, err, ran)
		}
	}
	for range 2 {
		if err := run(identityd.DecisionPending); err != nil {
			t.Fatal(err)
		}
	}
	if len(ran) != 2 || ran[0] == ran[1] || !strings.HasPrefix(ran[0], "local:") {
		t.Fatalf("each run needs its own local ID: %v", ran)
	}
}

// Restricting an interpreter would not restrict the agent it runs.
func TestAnInterpretedAgentIsNotRunRestricted(t *testing.T) {
	err := runRestricted(&unapproved{definition: "tool", program: "node.exe"}, nil, "local:h/tool/1")
	if err == nil || !strings.Contains(err.Error(), "was not started") {
		t.Fatalf("%v", err)
	}
}
