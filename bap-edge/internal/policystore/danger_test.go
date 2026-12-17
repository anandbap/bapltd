package policystore

import (
	"bap-edge/pkg/version"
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
)

// dangerCP is a control plane that can sign grants. It has a public-looking https address: grants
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

func (c *dangerCP) grant(id, asset string, ttl time.Duration) DangerGrant {
	g := DangerGrant{ID: id, Asset: asset, Issuer: c.url, KeyID: c.keyID, NotAfter: time.Now().Add(ttl).UTC().Format(time.RFC3339)}
	g.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(c.priv, DangerPayload(g)))
	return g
}

// enrolled returns a machine enrolled with c.
func (c *dangerCP) enrolled(t *testing.T, asset string) *Store {
	t.Helper()
	s := New(t.TempDir())
	if err := s.PinEnrollment(c.keyID, c.pubB64(), asset, c.url); err != nil {
		t.Fatal(err)
	}
	return s
}

func wantDanger(t *testing.T, s *Store, id string, want bool) string {
	t.Helper()
	got, why := s.DangerAllowed(id)
	if got != want {
		t.Fatalf("DangerAllowed(%s) = %v (%s), want %v", id, got, why, want)
	}
	return why
}

// What is signed must never change: the control plane and every client build the same bytes.
func TestDangerPayloadGoldenBytes(t *testing.T) {
	g := DangerGrant{ID: "audit-mode", Asset: "asset-1", Issuer: "https://cp.example.com", KeyID: "abcd1234abcd1234", NotAfter: "2030-01-02T03:04:05Z"}
	want := "bap-danger-v1\nissuer=https://cp.example.com\nasset=asset-1\nkey=abcd1234abcd1234\nid=audit-mode\nnot_after=2030-01-02T03:04:05Z\n"
	if got := string(DangerPayload(g)); got != want {
		t.Fatalf("signed bytes changed:\n%q\nwant\n%q", got, want)
	}
}

func TestDangerIsOffUntilTheControlPlaneSwitchesItOn(t *testing.T) {
	if version.DevOverridesAllowed() {
		t.Skip("developer build")
	}
	// A machine with no control plane gets nothing.
	un := New(t.TempDir())
	for _, id := range DangerOptions {
		wantDanger(t, un, id, false)
	}
	// An enrolled machine gets nothing until a grant arrives.
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	for _, id := range DangerOptions {
		wantDanger(t, s, id, false)
	}
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, true)
	wantDanger(t, s, DangerHooksDisabled, false) // one grant is one option
	wantDanger(t, s, "no-such-option", false)
}

func TestSwitchingAnOptionOffTakesEffectAtTheNextSync(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerHooksDisabled, "asset-1", time.Hour)})
	wantDanger(t, s, DangerHooksDisabled, true)
	s.StoreDangerGrants(nil) // the next response carries none
	wantDanger(t, s, DangerHooksDisabled, false)
}

func TestAnExpiredOrOverlongGrantIsOff(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", -time.Minute)})
	wantDanger(t, s, DangerAuditMode, false)
	// Even a correctly signed grant may not claim more than the cap.
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", 48*time.Hour)})
	wantDanger(t, s, DangerAuditMode, false)
}

// A grant that passed when stored must be checked again when used, so it cannot be edited on disk.
func TestAGrantEditedOnDiskIsOff(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, true)
	data, _ := os.ReadFile(s.dangerPath())
	later := time.Now().Add(23 * time.Hour).UTC().Format(time.RFC3339)
	edited := strings.Replace(string(data), s.mustGrantExpiry(t), later, 1)
	if edited == string(data) {
		t.Fatal("test setup: expiry not found")
	}
	_ = os.WriteFile(s.dangerPath(), []byte(edited), 0600)
	wantDanger(t, s, DangerAuditMode, false)
}

func (s *Store) mustGrantExpiry(t *testing.T) string {
	t.Helper()
	data, _ := os.ReadFile(s.dangerPath())
	i := strings.Index(string(data), `"not_after": "`)
	if i < 0 {
		t.Fatal("no grant stored")
	}
	rest := string(data)[i+len(`"not_after": "`):]
	return rest[:strings.Index(rest, `"`)]
}

// The case that matters: a machine must not be able to stand up its own control plane, switch
// everything on there, and carry that authority anywhere else.
func TestAGrantFromAnotherControlPlaneIsOff(t *testing.T) {
	real := newDangerCP(t, "https://cp.example.com")
	mine := newDangerCP(t, "https://cp.example.com") // a look-alike on the same address with its own key
	s := real.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{mine.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, false)
}

func TestAGrantForTheSameKeyButAnotherDomainIsOff(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	other := *cp
	other.url = "https://staging.example.com" // same key, different domain
	s.StoreDangerGrants([]DangerGrant{other.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, false)
}

func TestAGrantForAnotherMachineIsOff(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-2", time.Hour)})
	wantDanger(t, s, DangerAuditMode, false)
}

// Re-pointing the machine at a different control plane voids everything the first one granted.
func TestGrantsDoNotSurviveMovingToAnotherControlPlane(t *testing.T) {
	a := newDangerCP(t, "https://a.example.com")
	b := newDangerCP(t, "https://b.example.com")
	s := a.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{a.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, true)

	// The move itself is refused: no environment variable or flag allows it.
	t.Setenv("BAP_ALLOW_REPIN", "1")
	if err := s.PinEnrollment(b.keyID, b.pubB64(), "asset-1", b.url); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("moving to another control plane must be refused, got %v", err)
	}
	wantDanger(t, s, DangerAuditMode, true) // nothing changed

	// An administrator removes the enrollment and the machine enrolls with b.
	s.RemovePin()
	if err := s.PinEnrollment(b.keyID, b.pubB64(), "asset-1", b.url); err != nil {
		t.Fatal(err)
	}
	wantDanger(t, s, DangerAuditMode, false) // a's grant, still on disk, is worth nothing to b
}

// A control plane that only this machine can reach is the one a user stands up to authorise themselves.
func TestAControlPlaneOnThisMachineCanNeverSwitchAnythingOn(t *testing.T) {
	for _, url := range []string{"https://localhost:8443", "https://127.0.0.1:8443", "https://app.localhost", "http://cp.example.com", "https://[::1]:8443"} {
		cp := newDangerCP(t, url)
		s := cp.enrolled(t, "asset-1")
		s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
		if why := wantDanger(t, s, DangerAuditMode, false); why == "" {
			t.Errorf("%s: no reason given", url)
		}
	}
}

// An administrator's locked domain wins over whatever the profile says.
func TestTheAdministratorsLockedDomainDecides(t *testing.T) {
	cp := newDangerCP(t, "https://cp.example.com")
	s := cp.enrolled(t, "asset-1")
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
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

// A machine pinned before the control plane's address was recorded gets nothing until it has synced.
// An agent that can set an environment variable must not be able to point the check at a pin and a
// grant it made itself: both would verify, because it controls both sides.
func TestARedirectedTrustDirectoryIsNeverBelieved(t *testing.T) {
	cp := newDangerCP(t, "https://attacker.example.com")
	forged := cp.enrolled(t, "asset-1")
	forged.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, forged, DangerAuditMode, true) // the forgery is internally consistent...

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
	s.StoreDangerGrants([]DangerGrant{cp.grant(DangerAuditMode, "asset-1", time.Hour)})
	wantDanger(t, s, DangerAuditMode, false)
}
