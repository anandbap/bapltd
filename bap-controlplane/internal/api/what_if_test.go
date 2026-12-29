package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"bap-layers"
)

const whatIfPath = "/api/v1/tenancy/what-if"

type whatIfAnswer struct {
	Decisions []layers.Record `json:"decisions"`
	Proposed  []layers.Record `json:"proposed"`
}

func whatIf(t *testing.T, s *Server, who map[string]string, body map[string]any) whatIfAnswer {
	t.Helper()
	code, raw := as(s, who, "POST", whatIfPath, body)
	var out whatIfAnswer
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &out) != nil || len(out.Decisions) == 0 {
		t.Fatalf("what-if %v: %d %s", body, code, raw)
	}
	return out
}

func TestWhatIfAnswersForANodeWithoutSaving(t *testing.T) {
	s, payments, _ := rolesServer(t)
	admin := cookieFor(s, roleEnclave, "payments-admins")
	push := []string{layers.ControlGitPush}

	all := whatIf(t, s, admin, map[string]any{"node": "payments"})
	if len(all.Decisions) != len(layers.Controls())+len(layers.FloorControls) || all.Proposed != nil {
		t.Fatalf("%+v", all)
	}

	got := whatIf(t, s, admin, map[string]any{"node": "payments", "controls": push,
		"change": map[string]any{"set": map[string]any{layers.ControlGitPush: "deny"}}})
	if d := got.Decisions[0]; d.Level != "typed" || d.Source != "realm" {
		t.Fatalf("now: %+v", d)
	}
	if d := got.Proposed[0]; d.Level != "deny" || d.Source != "enclave" || d.Node != payments || d.Next == "" {
		t.Fatalf("proposed: %+v", d)
	}

	// A Realm admin can ask what a Realm change would do to an Enclave.
	got = whatIf(t, s, cookieFor(s, roleAdmin), map[string]any{"node": "payments", "controls": push,
		"change": map[string]any{"node": "realm", "rules": map[string]any{layers.ControlGitPush: map[string]any{"level": "deny"}}}})
	if d := got.Proposed[0]; d.Level != "deny" || d.Source != "realm" {
		t.Fatalf("realm change: %+v", d)
	}

	for _, node := range []string{payments, s.tenancy.Realm().ID} {
		if l, _ := s.tenancy.Layer(node); l.Version != 1 {
			t.Errorf("asking changed a layer: %+v", l)
		}
	}
}

func TestWhatIfRefusesWhatSavingWouldRefuse(t *testing.T) {
	s, _, _ := rolesServer(t)
	admin := cookieFor(s, roleEnclave, "payments-admins")
	if code, body := adminCall(s, "POST", "/api/v1/tenancy/layer", map[string]any{"node": "payments", "kill_switch": true}); code != http.StatusOK {
		t.Fatalf("freeze: %d %s", code, body)
	}
	for name, change := range map[string]map[string]any{
		"loosening a locked rule": {"set": map[string]any{layers.ControlGitPush: "allow"}},
		"turning the switch off":  {"kill_switch": false},
		"unknown control":         {"set": map[string]any{"git_push": "deny"}},
		"unknown field":           {"cedar_forbid": "forbid(principal, action, resource);"},
	} {
		if code, body := as(s, admin, "POST", whatIfPath, map[string]any{"node": "payments", "change": change}); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
}

func TestAnEnclaveRoleAsksOnlyAboutItsOwnEnclave(t *testing.T) {
	s, _, _ := rolesServer(t)
	viewer := cookieFor(s, roleEnclave, "payments-auditors")
	whatIf(t, s, viewer, map[string]any{"node": "payments"})
	for name, body := range map[string]map[string]any{
		"another enclave": {"node": "trading"},
		"the realm":       {"node": "realm"},
		"a missing node":  {"node": "nowhere"},
		"a realm change":  {"node": "payments", "change": map[string]any{"node": "realm", "rules": map[string]any{}}},
		"another's layer": {"node": "payments", "change": map[string]any{"node": "trading"}},
	} {
		if code, raw := as(s, viewer, "POST", whatIfPath, body); code != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
}

// The answer is the one a machine would get: fleet switches and exceptions that name it count.
func TestWhatIfMatchesWhatAMachineWouldDecide(t *testing.T) {
	s, payments, trading := rolesServer(t)
	boss := cookieFor(s, roleAdmin)
	for asset, enclave := range map[string]string{"asset-a": payments, "asset-b": trading} {
		if _, err := s.tenancy.Enrol(asset, enclave); err != nil {
			t.Fatal(err)
		}
	}
	if code, body := as(s, boss, "POST", "/api/v1/tenancy/exceptions", map[string]any{"control": layers.ControlInstallers,
		"target": "machine:asset-a", "level": "typed", "reason": "vendor upgrade", "hours": 1}); code != http.StatusCreated {
		t.Fatalf("exception: %d %s", code, body)
	}
	ask := map[string]any{"node": "payments", "controls": []string{layers.ControlInstallers}}
	if d := whatIf(t, s, boss, ask).Decisions[0]; d.Source == "exception" {
		t.Fatalf("no machine named: %+v", d)
	}
	ask["machine"] = "asset-a"
	if d := whatIf(t, s, boss, ask).Decisions[0]; d.Source != "exception" || d.Level != "typed" {
		t.Fatalf("its exception: %+v", d)
	}
	ask["machine"] = "asset-b"
	if code, body := as(s, boss, "POST", whatIfPath, ask); code != http.StatusBadRequest {
		t.Errorf("a machine of another enclave: %d %s", code, body)
	}

	s.policyStore.SetKillSwitch(true)
	if d := whatIf(t, s, boss, map[string]any{"node": "payments", "controls": []string{layers.ControlInspect}}).Decisions[0]; d.Source != "frozen" || d.Level != "deny" {
		t.Fatalf("fleet kill switch: %+v", d)
	}
}
