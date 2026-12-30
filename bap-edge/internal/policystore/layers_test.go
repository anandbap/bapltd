package policystore

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"time"

	"bap-layers"
)

// layersFor is what the control plane sends asset-A: a baseline realm and one enclave.
func (cp *fakeCP) layersFor(t *testing.T, realmVersion, membership uint64, kill bool, set map[string]layers.Level) *layers.Bundle {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	realm := layers.Baseline("r")
	realm.Version, realm.ExpiresAt, realm.KillSwitch = realmVersion, expires, kill
	enclave := layers.Layer{Node: "e", Kind: layers.KindEnclave, Parent: "r", Version: membership, ExpiresAt: expires, Set: set}
	b := &layers.Bundle{}
	for _, l := range []layers.Layer{realm, enclave} {
		signed, err := layers.Seal(l, cp.priv, cp.keyID)
		if err != nil {
			t.Fatal(err)
		}
		b.Layers = append(b.Layers, signed)
	}
	m, err := layers.SealMembership(layers.Membership{Asset: "asset-A", Realm: "r", Enclave: "e", Version: membership, ExpiresAt: expires}, cp.priv, cp.keyID)
	if err != nil {
		t.Fatal(err)
	}
	b.Membership = &m
	return b
}

func syncOnce(t *testing.T, s *Store, cp *fakeCP) {
	t.Helper()
	if _, _, err := s.SyncWithServer(cp.srv.URL, "", 2*time.Second); err != nil {
		t.Fatal(err)
	}
}

func decideCached(s *Store, control string) layers.Decision {
	return layers.Evaluate(s.LayerStack(), []string{control}, time.Now())
}

func TestCachedLayersDecideAsTheControlPlaneDoes(t *testing.T) {
	cp := newFakeCP(t)
	cp.layers = cp.layersFor(t, 2, 1, false, map[string]layers.Level{layers.ControlGitPush: layers.Passkey})
	s := newManagedStore(t, cp, "asset-A")
	sent := cp.layers.Stack(ed25519.PublicKey(cp.pub), "asset-A")

	cp.srv.Close()
	offline := New(s.Directory())
	offline.SetAssetID("asset-A")
	for control, want := range map[string]layers.Level{
		layers.ControlInspect: layers.Allow, layers.ControlGitPush: layers.Passkey, layers.ControlInterpreters: layers.Typed,
		layers.ControlExfilTools: layers.Deny, layers.FloorCredentials: layers.Deny, "made-up": layers.Deny,
	} {
		online := layers.Evaluate(sent, []string{control}, time.Now())
		if got := decideCached(offline, control); got != online || got.Level != want {
			t.Errorf("%s: online %+v, offline %+v, want %s", control, online, got, want)
		}
	}
}

func TestCachedLayersRefuseRollbackAndTampering(t *testing.T) {
	cp := newFakeCP(t)
	old := cp.layersFor(t, 2, 1, false, nil)
	cp.layers = old
	s := newManagedStore(t, cp, "asset-A")

	// A newer layer arrives with an unchanged policy bundle.
	cp.layers = cp.layersFor(t, 3, 2, false, map[string]layers.Level{layers.ControlInspect: layers.Deny})
	syncOnce(t, s, cp)
	if got := decideCached(s, layers.ControlInspect); got.Level != layers.Deny || got.Source != layers.SourceEnclave {
		t.Fatalf("after an update: %+v", got)
	}

	cp.layers = old
	syncOnce(t, s, cp)
	if got := decideCached(s, layers.ControlInspect); got.Level != layers.Deny {
		t.Fatalf("an older bundle replaced the newer one: %+v", got)
	}

	if err := os.WriteFile(s.layersPath(), []byte(`{"layers":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := decideCached(s, layers.ControlInspect); got.Level != layers.Deny || got.Source != layers.SourceLayerMissing {
		t.Fatalf("emptied cache: %+v", got)
	}
}

func TestLayersFollowKillSwitchAndKeyRotation(t *testing.T) {
	cp := newFakeCP(t)
	cp.layers = cp.layersFor(t, 2, 1, false, nil)
	s := newManagedStore(t, cp, "asset-A")

	cp.rotate()
	cp.layers = cp.layersFor(t, 3, 1, false, nil)
	syncOnce(t, s, cp)
	if got := decideCached(s, layers.ControlInspect); got.Level != layers.Allow || got.Version != 3 {
		t.Fatalf("after rotation: %+v", got)
	}

	cp.kill, cp.version = true, cp.version+1
	cp.layers = cp.layersFor(t, 4, 1, true, nil)
	if _, _, err := s.SyncWithServer(cp.srv.URL, "", 2*time.Second); !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("want the kill switch, got %v", err)
	}
	if got := decideCached(s, layers.ControlInspect); got.Source != layers.SourceFrozen {
		t.Fatalf("offline after the kill switch: %+v", got)
	}
}

// A control plane that was reinstalled names a new realm, so enrolling again must forget the old one.
func TestEnrollingAgainForgetsTheCachedLayers(t *testing.T) {
	cp := newFakeCP(t)
	cp.layers = cp.layersFor(t, 9, 5, false, nil)
	s := newManagedStore(t, cp, "asset-A")
	if err := s.PinEnrollment(cp.keyID, base64.StdEncoding.EncodeToString(cp.pub), "asset-A", cp.srv.URL); err != nil {
		t.Fatal(err)
	}
	if got := decideCached(s, layers.ControlInspect); got.Source != layers.SourceLayerMissing {
		t.Fatalf("%+v", got)
	}
}

func TestUnenrolledMachineHasNoLayers(t *testing.T) {
	if got := decideCached(New(t.TempDir()), layers.ControlInspect); got.Level != layers.Deny || got.Source != layers.SourceLayerMissing {
		t.Fatalf("%+v", got)
	}
}
