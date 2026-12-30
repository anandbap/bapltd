package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"bap-edge/pkg/version"
	"bap-layers"
)

// dangerCP is a control plane that can sign layers. It has a public-looking https address: switches
// from a loopback or plain-http control plane are refused, which a test server could not show.
type dangerCP struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	keyID string
	url   string
}

func newDangerCP(t *testing.T, url string) *dangerCP {
	t.Helper()
	if version.DevOverridesAllowed() {
		t.Skip("a developer build keeps the local switches; these tests are about distribution builds")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	return &dangerCP{pub: pub, priv: priv, keyID: hex.EncodeToString(sum[:8]), url: url}
}

func (c *dangerCP) pubB64() string { return base64.StdEncoding.EncodeToString(c.pub) }

// enrolled returns a machine enrolled with c.
func (c *dangerCP) enrolled(t *testing.T, asset string) *Store {
	t.Helper()
	s := New(t.TempDir())
	if err := s.PinEnrollment(c.keyID, c.pubB64(), asset, c.url); err != nil {
		t.Fatal(err)
	}
	s.SetAssetID(asset)
	return s
}

// switches sends the machine a Realm that sets the named switches to allow, and an Enclave.
func (c *dangerCP) switches(t *testing.T, s *Store, version uint64, ttl time.Duration, on ...string) {
	t.Helper()
	expires := time.Now().Add(ttl)
	realm := layers.Baseline("r")
	realm.Version, realm.ExpiresAt = version, expires
	for _, id := range on {
		rule := realm.Rules[id]
		rule.Level = layers.Allow
		realm.Rules[id] = rule
	}
	b := layers.Bundle{}
	for _, l := range []layers.Layer{realm, {Node: "e", Kind: layers.KindEnclave, Parent: "r", Version: version, ExpiresAt: expires}} {
		signed, err := layers.Seal(l, c.priv, c.keyID)
		if err != nil {
			t.Fatal(err)
		}
		b.Layers = append(b.Layers, signed)
	}
	m, err := layers.SealMembership(layers.Membership{Asset: s.AssetID(), Realm: "r", Enclave: "e", Version: version, ExpiresAt: expires}, c.priv, c.keyID)
	if err != nil {
		t.Fatal(err)
	}
	b.Membership = &m
	if err := s.StoreLayers(b); err != nil {
		t.Fatal(err)
	}
}

func wantDanger(t *testing.T, s *Store, id string, want bool) string {
	t.Helper()
	got, why := s.DangerAllowed(id)
	if got != want {
		t.Fatalf("DangerAllowed(%s) = %v (%s), want %v", id, got, why, want)
	}
	return why
}

func TestASwitchIsOffUntilTheLayersAllowIt(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	un := New(t.TempDir()) // a machine with no control plane gets nothing
	s := cp.enrolled(t, "asset-1")
	for _, id := range DangerOptions {
		wantDanger(t, un, id, false)
		wantDanger(t, s, id, false) // enrolled, but no layers yet
	}
	cp.switches(t, s, 1, time.Hour)
	wantDanger(t, s, DangerAuditMode, false) // the baseline denies every switch
	cp.switches(t, s, 2, time.Hour, DangerAuditMode)
	wantDanger(t, s, DangerAuditMode, true)
	wantDanger(t, s, DangerHooksDisabled, false)
	wantDanger(t, s, "no-such-option", false)
	cp.switches(t, s, 3, time.Hour) // switched off again at the next sync
	wantDanger(t, s, DangerAuditMode, false)
}

// Only a developer build has the developer override, whatever the layers say.
func TestAReleaseBuildHasNoDeveloperOverride(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	cp.switches(t, s, 1, time.Hour, DangerDevOverride)
	if why := wantDanger(t, s, DangerDevOverride, false); !strings.Contains(why, "developer build") {
		t.Errorf("the reason should say why: %s", why)
	}
}

func TestExpiredOrEditedLayersSwitchNothingOn(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	cp.switches(t, s, 1, -time.Minute, DangerAuditMode)
	wantDanger(t, s, DangerAuditMode, false)
	cp.switches(t, s, 2, time.Hour, DangerAuditMode)
	wantDanger(t, s, DangerAuditMode, true)
	data, err := os.ReadFile(s.layersPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.layersPath(), data[:len(data)/2], 0600); err != nil {
		t.Fatal(err)
	}
	wantDanger(t, s, DangerAuditMode, false)
}

// A control plane that only this machine can reach is the one a user stands up to authorise themselves.
func TestAControlPlaneOnThisMachineCanNeverSwitchAnythingOn(t *testing.T) {
	for _, url := range []string{"https://localhost:8443", "https://127.0.0.1:8443", "https://app.localhost", "http://cp.example.com", "https://[::1]:8443"} {
		cp := newDangerCP(t, url)
		s := cp.enrolled(t, "asset-1")
		cp.switches(t, s, 1, time.Hour, DangerAuditMode)
		if why := wantDanger(t, s, DangerAuditMode, false); why == "" {
			t.Errorf("%s: no reason given", url)
		}
	}
}

// An administrator's locked domain wins over whatever the profile says.
func TestTheAdministratorsLockedDomainDecides(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	cp.switches(t, s, 1, time.Hour, DangerAuditMode)
	wantDanger(t, s, DangerAuditMode, true)

	old := LockedServerProvider
	t.Cleanup(func() { LockedServerProvider = old })
	LockedServerProvider = func() (string, bool) { return "https://corp.example.com", true }
	why := wantDanger(t, s, DangerAuditMode, false)
	if !strings.Contains(why, "locked") {
		t.Errorf("the reason should say why: %s", why)
	}
	// And a machine locked to corp cannot enroll with anything else.
	fresh := New(t.TempDir())
	if err := fresh.PinEnrollment(cp.keyID, cp.pubB64(), "asset-1", cp.url); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("enrolling away from the locked control plane must be refused, got %v", err)
	}
	// Locked to the right one, everything works again.
	LockedServerProvider = func() (string, bool) { return "https://CP.example.com/", true }
	wantDanger(t, s, DangerAuditMode, true)
}

// An agent that can set an environment variable must not be able to point the check at a pin and
// layers it made itself: both would verify, because it controls both sides.
func TestARedirectedTrustDirectoryIsNeverBelieved(t *testing.T) {
	cp := newDangerCP(t, "https://attacker.example.com")
	forged := cp.enrolled(t, "asset-1")
	cp.switches(t, forged, 1, time.Hour, DangerAuditMode)

	for _, name := range []string{"BAP_POLICY_DIR", "BAP_STATE_DIR"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, forged.directory)
			got, why := DangerAllowed(DangerAuditMode)
			if got {
				t.Fatalf("%s pointed the gate at a forged enrollment and it was believed: %s", name, why)
			}
			if !strings.Contains(why, name) {
				t.Fatalf("the refusal must name the variable: %q", why)
			}
		})
	}
}

func TestAPinWithoutADomainGetsNothing(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := New(t.TempDir())
	if err := s.writePin(TrustAnchor{KeyID: cp.keyID, PublicKey: cp.pubB64(), AssetID: "asset-1"}); err != nil {
		t.Fatal(err)
	}
	s.SetAssetID("asset-1")
	cp.switches(t, s, 1, time.Hour, DangerAuditMode)
	wantDanger(t, s, DangerAuditMode, false)
}
