package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

func dangerPost(s *Server, admin bool, body map[string]any) (int, string) {
	w := settingsCall(s, http.MethodPost, "/api/v1/admin/policy/settings", map[string]any{"danger": body}, admin)
	return w.Code, w.Body.String()
}

func syncGrants(t *testing.T, s *Server, token, claimedAsset string) []policy.DangerGrant {
	t.Helper()
	w := call(s, http.MethodPost, "/api/v1/policy/sync", map[string]any{"asset_id": claimedAsset, "installed_version": 0},
		map[string]string{"Authorization": "Bearer " + token})
	var resp policy.SyncResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != 200 {
		t.Fatalf("sync: %d %s", w.Code, w.Body.String())
	}
	return resp.DangerGrants
}

func enableBody(asset string) map[string]any {
	return map[string]any{"asset_id": asset, "option": policy.DangerAuditMode, "enabled": true, "hours": 1.0, "reason": "debugging a hook", "confirm": asset}
}

func TestDangerZoneNeedsAnAdministrator(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pol.SetIssuer("https://cp.example.com")
	_, _ = enroll(t, s, "dev-box", "inst-a", "asset-a")
	if code, _ := dangerPost(s, false, enableBody("asset-a")); code != http.StatusUnauthorized {
		t.Fatalf("a caller who is not an administrator got %d", code)
	}
}

func TestDangerZoneRefusesWhatIsNotExplicit(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pol.SetIssuer("https://cp.example.com")
	_, _ = enroll(t, s, "dev-box", "inst-a", "asset-a")

	for name, mutate := range map[string]func(map[string]any){
		"no confirmation":    func(b map[string]any) { delete(b, "confirm") },
		"wrong confirmation": func(b map[string]any) { b["confirm"] = "asset-b" },
		"no duration":        func(b map[string]any) { delete(b, "hours") },
		"too long":           func(b map[string]any) { b["hours"] = 25.0 },
		"no reason":          func(b map[string]any) { b["reason"] = "  " },
		"unknown option":     func(b map[string]any) { b["option"] = "everything" },
		"fleet":              func(b map[string]any) { b["asset_id"] = "*"; b["confirm"] = "*" },
		"unknown machine":    func(b map[string]any) { b["asset_id"] = "asset-z"; b["confirm"] = "asset-z" },
	} {
		t.Run(name, func(t *testing.T) {
			b := enableBody("asset-a")
			mutate(b)
			if code, body := dangerPost(s, true, b); code != http.StatusBadRequest {
				t.Fatalf("got %d: %s", code, body)
			}
			if got := pol.Settings().Danger.On; len(got) != 0 {
				t.Fatalf("a refused request still switched something on: %+v", got)
			}
		})
	}
}

func TestDangerZoneMustBeSentOnItsOwn(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pol.SetIssuer("https://cp.example.com")
	_, _ = enroll(t, s, "dev-box", "inst-a", "asset-a")
	w := settingsCall(s, http.MethodPost, "/api/v1/admin/policy/settings",
		map[string]any{"danger": enableBody("asset-a"), "zsp_read_exempt": true}, true)
	if w.Code != http.StatusBadRequest || len(pol.Settings().Danger.On) != 0 {
		t.Fatalf("a mixed request must change nothing: %d %s", w.Code, w.Body.String())
	}
}

func TestDangerZoneCannotBeSwitchedOnWithoutAPublicAddress(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir()) // no SetIssuer: BAP_PUBLIC_URL is unset
	_, _ = enroll(t, s, "dev-box", "inst-a", "asset-a")
	code, body := dangerPost(s, true, enableBody("asset-a"))
	if code != http.StatusBadRequest || !strings.Contains(body, "BAP_PUBLIC_URL") {
		t.Fatalf("got %d: %s", code, body)
	}
	if len(pol.Settings().Danger.On) != 0 {
		t.Fatal("something was switched on")
	}
}

// The machine named in a sync request body is ignored: grants follow the enrollment credential.
func TestDangerGrantsFollowTheCredentialNotTheRequestBody(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pol.SetIssuer("https://cp.example.com")
	tokenA, _ := enroll(t, s, "box-a", "inst-a", "asset-a")
	tokenB, _ := enroll(t, s, "box-b", "inst-b", "asset-b")

	if code, body := dangerPost(s, true, enableBody("asset-a")); code != http.StatusOK {
		t.Fatalf("enable: %d %s", code, body)
	}
	if got := syncGrants(t, s, tokenA, "asset-a"); len(got) != 1 || got[0].ID != policy.DangerAuditMode || got[0].Asset != "asset-a" || got[0].Issuer != "https://cp.example.com" {
		t.Fatalf("machine A: %+v", got)
	} else if !policy.VerifyEd25519(pol.Signer().PublicKeyB64(), policy.DangerPayload(got[0]), got[0].Signature) {
		t.Fatal("the grant does not verify under the control plane's key")
	}
	if got := syncGrants(t, s, tokenB, "asset-a"); len(got) != 0 {
		t.Fatalf("machine B claimed machine A's id in the body and was given %+v", got)
	}
	// And one that is not enrolled at all gets none.
	w := call(s, http.MethodPost, "/api/v1/policy/sync", map[string]any{"asset_id": "asset-a"}, nil)
	var resp policy.SyncResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if len(resp.DangerGrants) != 0 {
		t.Fatalf("an unauthenticated caller was given %+v", resp.DangerGrants)
	}

	off := map[string]any{"asset_id": "asset-a", "option": policy.DangerAuditMode, "enabled": false}
	if code, body := dangerPost(s, true, off); code != http.StatusOK {
		t.Fatalf("disable: %d %s", code, body)
	}
	if got := syncGrants(t, s, tokenA, "asset-a"); len(got) != 0 {
		t.Fatalf("switched off, still granted: %+v", got)
	}
}
