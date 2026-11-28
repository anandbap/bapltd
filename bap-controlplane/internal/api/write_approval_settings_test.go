package api

import (
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

func TestWriteApprovalSettingRoute(t *testing.T) {
	s, store := newSettingsServer(t, t.TempDir())
	const path = "/api/v1/admin/policy/settings"
	weaken := map[string]any{"write_approval": map[string]any{"approver": policy.ApproverRequesterAfterSignIn}}
	defaults := store.WriteApproval()

	if w := settingsCall(s, http.MethodPost, path, weaken, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("without the administrator: %d %s", w.Code, w.Body.String())
	}
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	if w := call(s, http.MethodPost, path, weaken, map[string]string{"Authorization": "Bearer " + token}); w.Code != http.StatusUnauthorized {
		t.Fatalf("with a workstation credential: %d %s", w.Code, w.Body.String())
	}
	approval := weaken["write_approval"]
	for name, body := range map[string]map[string]any{
		"empty":          {"write_approval": map[string]any{}},
		"unknown value":  {"write_approval": map[string]any{"approver": "anyone"}},
		"one machine":    {"write_approval": approval, "asset_id": "asset-a"},
		"with prompts":   {"write_approval": approval, "prompt_capture": "off"},
		"with exemption": {"write_approval": approval, "zsp_read_exempt": true},
	} {
		if w := settingsCall(s, http.MethodPost, path, body, true); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if got := store.WriteApproval(); got != defaults || store.PromptCaptureMode() == policy.PromptCaptureOff {
		t.Fatalf("a refused request changed settings: %+v %s", got, store.PromptCaptureMode())
	}

	w := settingsCall(s, http.MethodPost, path, weaken, true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"approver":"requester_after_sign_in"`) {
		t.Fatalf("change: %d %s", w.Code, w.Body.String())
	}
	recorded := false
	for _, ev := range s.auditStore.List(0) {
		if ev.Executable == "POLICY_SETTINGS" && strings.Contains(ev.FullCommand, "approver=requester_after_sign_in") && strings.Contains(ev.Reason, "from approver=other_person") {
			recorded = true
		}
	}
	if !recorded {
		t.Error("the change was not recorded with its earlier value")
	}
}
