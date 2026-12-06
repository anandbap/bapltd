package policy

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func newPermStore(t *testing.T) (*Store, string) {
	t.Helper()
	st := NewStore("permit(principal, action, resource);", "{}")
	path := filepath.Join(t.TempDir(), "policy-settings.json")
	if err := st.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	return st, path
}

// Golden vector shared with bap-edge/internal/policystore.
func TestPermissionTiersSignedPayloadGolden(t *testing.T) {
	b := Bundle{Version: 3, Digest: "d", UpdatedAt: "u", ZSPReadExempt: true}
	base := string(CanonicalBundlePayload(b, "a"))
	if strings.Contains(base, "permission_tiers") {
		t.Fatalf("a fleet without toggles must sign exactly the old bytes: %q", base)
	}
	b.PermissionTiers = map[string]string{"interpreters": "allow", "git-push": "allow"}
	if got, want := string(CanonicalBundlePayload(b, "a")), base+"permission_tiers=git-push:allow,interpreters:allow\n"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	b.PermissionTiers = map[string]string{"git-push": "approve", "no-such-toggle": "allow", "git-local": "allow"}
	if got := string(CanonicalBundlePayload(b, "a")); got != base {
		t.Fatalf("defaults and unknown toggles must not be signed: %q", got)
	}
}

func TestPermissionTogglesSetResetAndPersist(t *testing.T) {
	st, path := newPermStore(t)
	v0 := st.GetBundle().Version
	if err := st.SetPermissionTier("git-push", "allow"); err != nil {
		t.Fatal(err)
	}
	if st.GetBundle().Version <= v0 {
		t.Fatal("a change must advance the policy version so clients pick it up")
	}
	if got := st.PermissionTiers(); got["git-push"] != "allow" || len(got) != 1 {
		t.Fatalf("unexpected tiers %v", got)
	}
	// Setting a toggle back to its default stores nothing.
	if err := st.SetPermissionTier("git-push", "approve"); err != nil {
		t.Fatal(err)
	}
	if len(st.PermissionTiers()) != 0 {
		t.Fatalf("default tier must not be stored: %v", st.PermissionTiers())
	}

	if err := st.SetPermissionPreset("push-only"); err != nil {
		t.Fatal(err)
	}
	eff := st.EffectivePermissionTiers()
	if eff["git-push"] != "approve" || eff["interpreters"] != "allow" || eff["git-local"] != "allow" {
		t.Fatalf("push-only must keep push gated and open the rest: %v", eff)
	}

	// Survives a restart.
	again := NewStore("permit(principal, action, resource);", "{}")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if again.EffectivePermissionTiers()["interpreters"] != "allow" {
		t.Fatalf("toggles must survive a restart: %v", again.PermissionTiers())
	}
	if err := again.ResetPermissionTiers(); err != nil || len(again.PermissionTiers()) != 0 {
		t.Fatalf("reset must clear toggles: %v %v", err, again.PermissionTiers())
	}
}

func TestPermissionTogglesRejectBadInput(t *testing.T) {
	st, _ := newPermStore(t)
	for _, c := range [][2]string{{"no-such-toggle", "allow"}, {"git-push", "maybe"}, {"", "allow"}, {"credentials", "allow"}} {
		if err := st.SetPermissionTier(c[0], c[1]); !errors.Is(err, ErrPermissionSetting) {
			t.Errorf("%v: expected ErrPermissionSetting, got %v", c, err)
		}
	}
	if err := st.SetPermissionPreset("yolo"); !errors.Is(err, ErrPermissionSetting) {
		t.Fatalf("unknown preset: %v", err)
	}
	if len(st.PermissionTiers()) != 0 {
		t.Fatal("a refused change must change nothing")
	}
}

func TestEveryPresetOnlyUsesKnownTogglesAndNeverTouchesCredentials(t *testing.T) {
	toggles, presets := PermissionCatalog()
	known := map[string]bool{}
	for _, tg := range toggles {
		known[tg.ID] = true
		if !ValidPermissionTier(tg.Default) {
			t.Errorf("toggle %s has invalid default %q", tg.ID, tg.Default)
		}
	}
	for _, p := range presets {
		for id, tier := range p.Tiers {
			if !known[id] || !ValidPermissionTier(tier) {
				t.Errorf("preset %s: bad toggle %s=%s", p.ID, id, tier)
			}
		}
	}
	if known["credentials"] || known["policy-files"] {
		t.Fatal("credential and policy rules must never be toggles")
	}
}

func TestSyncDeliversPermissionTogglesToClients(t *testing.T) {
	st, _ := newPermStore(t)
	if err := st.SetPermissionPreset("developer"); err != nil {
		t.Fatal(err)
	}
	resp := st.Sync(SyncRequest{AgentID: "a", AssetID: "asset-1"})
	if resp.Bundle == nil || resp.Bundle.PermissionTiers["interpreters"] != "allow" {
		t.Fatalf("sync must carry the toggles: %+v", resp.Bundle)
	}
}
