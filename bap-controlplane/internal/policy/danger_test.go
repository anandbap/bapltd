package policy

import (
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dangerStore(t *testing.T, issuer string) (*Store, *Signer) {
	t.Helper()
	s := NewStore("permit(principal, action, resource);", "")
	sg, err := NewSignerFromSeed(make([]byte, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	s.SetSigner(sg)
	s.SetIssuer(issuer)
	s.BindEnrolledAsset("inst-1", "asset-1")
	return s, sg
}

// The bytes clients verify. bap-edge/internal/policystore and cchook carry the same test.
func TestDangerPayloadGoldenBytes(t *testing.T) {
	g := DangerGrant{ID: "audit-mode", Asset: "asset-1", Issuer: "https://cp.example.com", KeyID: "abcd1234abcd1234", NotAfter: "2030-01-02T03:04:05Z"}
	want := "bap-danger-v1\nissuer=https://cp.example.com\nasset=asset-1\nkey=abcd1234abcd1234\nid=audit-mode\nnot_after=2030-01-02T03:04:05Z\n"
	if got := string(DangerPayload(g)); got != want {
		t.Fatalf("signed bytes changed:\n%q\nwant\n%q", got, want)
	}
}

func TestNothingIsOnUntilAnAdministratorSwitchesItOn(t *testing.T) {
	s, _ := dangerStore(t, "https://cp.example.com")
	if r := s.Sync(SyncRequest{AssetID: "asset-1"}); len(r.DangerGrants) != 0 {
		t.Fatalf("a machine nobody switched anything on for was given %+v", r.DangerGrants)
	}
	if snap := s.Settings().Danger; len(snap.On) != 0 || len(snap.Options) != len(DangerOptions) {
		t.Fatalf("snapshot = %+v", snap)
	}
}

func TestAGrantIsSignedForOneMachineOneDomainAndIsShortLived(t *testing.T) {
	s, sg := dangerStore(t, "https://CP.example.com/")
	if _, err := s.SetDanger("asset-1", DangerAuditMode, true, 8*time.Hour, "admin", "debugging"); err != nil {
		t.Fatal(err)
	}
	r := s.Sync(SyncRequest{AssetID: "asset-1"})
	if len(r.DangerGrants) != 1 {
		t.Fatalf("want one grant, got %+v", r.DangerGrants)
	}
	g := r.DangerGrants[0]
	if g.ID != DangerAuditMode || g.Asset != "asset-1" || g.Issuer != "https://cp.example.com" || g.KeyID != sg.KeyID() {
		t.Fatalf("grant = %+v", g)
	}
	if !VerifyEd25519(sg.PublicKeyB64(), DangerPayload(g), g.Signature) {
		t.Fatal("the grant does not verify under the control plane's key")
	}
	until, _ := time.Parse(time.RFC3339, g.NotAfter)
	if d := time.Until(until); d > DangerGrantTTL+time.Minute || d < DangerGrantTTL-time.Minute {
		t.Fatalf("an 8 hour switch must still be delivered as a %s grant, got %s", DangerGrantTTL, d)
	}
	// Another machine, an unauthenticated caller, and the fleet get nothing.
	s.BindEnrolledAsset("inst-2", "asset-2")
	for _, asset := range []string{"asset-2", "", FleetAssetID} {
		if r := s.Sync(SyncRequest{AssetID: asset}); len(r.DangerGrants) != 0 {
			t.Fatalf("asset %q was given %+v", asset, r.DangerGrants)
		}
	}
	// The CURRENT shortcut carries them too.
	cur := s.Sync(SyncRequest{AssetID: "asset-1", InstalledVersion: s.GetBundle().Version, InstalledDigest: s.GetBundle().Digest, InstalledKeyID: sg.KeyID(), InstalledAssetID: "asset-1"})
	if cur.Directive == DirectiveCurrent && len(cur.DangerGrants) != 1 {
		t.Fatalf("a CURRENT answer must carry the grants too: %+v", cur)
	}
}

func TestSwitchingOffStopsTheGrants(t *testing.T) {
	s, _ := dangerStore(t, "https://cp.example.com")
	_, _ = s.SetDanger("asset-1", DangerHooksDisabled, true, time.Hour, "admin", "x")
	if len(s.Sync(SyncRequest{AssetID: "asset-1"}).DangerGrants) != 1 {
		t.Fatal("setup")
	}
	if _, err := s.SetDanger("asset-1", DangerHooksDisabled, false, 0, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if got := s.Sync(SyncRequest{AssetID: "asset-1"}).DangerGrants; len(got) != 0 {
		t.Fatalf("switched off, still granted: %+v", got)
	}
}

func TestADangerSwitchRefusesWhatCannotBeDoneSafely(t *testing.T) {
	good := "https://cp.example.com"
	for name, tc := range map[string]struct {
		issuer, asset, id string
		d                 time.Duration
		reason            string
	}{
		"fleet":            {good, FleetAssetID, DangerAuditMode, time.Hour, "x"},
		"no machine":       {good, "", DangerAuditMode, time.Hour, "x"},
		"unknown machine":  {good, "asset-9", DangerAuditMode, time.Hour, "x"},
		"unknown option":   {good, "asset-1", "everything", time.Hour, "x"},
		"too long":         {good, "asset-1", DangerAuditMode, 25 * time.Hour, "x"},
		"too short":        {good, "asset-1", DangerAuditMode, time.Minute, "x"},
		"no reason":        {good, "asset-1", DangerAuditMode, time.Hour, "  "},
		"no public url":    {"", "asset-1", DangerAuditMode, time.Hour, "x"},
		"plain http":       {"http://cp.example.com", "asset-1", DangerAuditMode, time.Hour, "x"},
		"a local address":  {"https://localhost:8443", "asset-1", DangerAuditMode, time.Hour, "x"},
		"loopback address": {"https://127.0.0.1", "asset-1", DangerAuditMode, time.Hour, "x"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := dangerStore(t, tc.issuer)
			_, err := s.SetDanger(tc.asset, tc.id, true, tc.d, "admin", tc.reason)
			if err == nil || !strings.Contains(err.Error(), ErrDangerSetting.Error()) {
				t.Fatalf("want a refusal, got %v", err)
			}
			if got := s.Sync(SyncRequest{AssetID: "asset-1"}).DangerGrants; len(got) != 0 {
				t.Fatalf("a refused switch still produced grants: %+v", got)
			}
		})
	}
}

// A control plane that cannot name itself must issue nothing, even if a switch was stored earlier.
func TestNoGrantsWithoutAPublicAddress(t *testing.T) {
	s, _ := dangerStore(t, "https://cp.example.com")
	_, _ = s.SetDanger("asset-1", DangerAuditMode, true, time.Hour, "admin", "x")
	s.SetIssuer("")
	if got := s.Sync(SyncRequest{AssetID: "asset-1"}).DangerGrants; len(got) != 0 {
		t.Fatalf("a control plane with no public address issued %+v", got)
	}
	if p := s.Settings().Danger.Problem; !strings.Contains(p, "BAP_PUBLIC_URL") {
		t.Fatalf("the admin must be told why: %q", p)
	}
}

func TestDangerSwitchesSurviveARestartAndExpire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, _ := dangerStore(t, "https://cp.example.com")
	if err := s.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDanger("asset-1", DangerAuditMode, true, time.Hour, "admin", "x"); err != nil {
		t.Fatal(err)
	}
	again, _ := dangerStore(t, "https://cp.example.com")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if len(again.Settings().Danger.On["asset-1"]) != 1 {
		t.Fatalf("the switch did not survive a restart: %+v", again.Settings().Danger)
	}
	// An expired switch is gone from the view and from the grants.
	again.mu.Lock()
	e := again.dangerOn["asset-1"][DangerAuditMode]
	e.Until = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	again.dangerOn["asset-1"][DangerAuditMode] = e
	again.mu.Unlock()
	if len(again.Settings().Danger.On) != 0 || len(again.Sync(SyncRequest{AssetID: "asset-1"}).DangerGrants) != 0 {
		t.Fatal("an expired switch must not be shown or granted")
	}
}
