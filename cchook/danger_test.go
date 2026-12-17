package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dangerCP signs grants the way the control plane does.
type dangerCP struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	keyID string
	url   string
}

func newDangerCP(url string) *dangerCP {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	return &dangerCP{pub: pub, priv: priv, keyID: hex.EncodeToString(sum[:8]), url: url}
}

func (c *dangerCP) grant(id, asset string, ttl time.Duration) dangerGrant {
	g := dangerGrant{ID: id, Asset: asset, Issuer: c.url, KeyID: c.keyID, NotAfter: time.Now().Add(ttl).UTC().Format(time.RFC3339)}
	g.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(c.priv, dangerPayload(g)))
	return g
}

// distribution makes this test binary behave like a distribution build of the hook, on a machine
// whose policy directory is private to the test.
func distribution(t *testing.T) string {
	t.Helper()
	old := AllowDevOverrides
	AllowDevOverrides = "false"
	t.Cleanup(func() { AllowDevOverrides = old })
	dir := t.TempDir()
	t.Setenv("BAP_POLICY_DIR", "")
	t.Setenv("BAP_STATE_DIR", "")
	trustDirSeam = dir
	t.Cleanup(func() { trustDirSeam = "" })
	prevManaged := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = prevManaged })
	for _, k := range []string{"BAP_HOOKS", "BAP_DISABLE_HOOKS", "BAP_MODE", "BAP_ENFORCEMENT_MODE"} {
		t.Setenv(k, "")
	}
	dangerNoticeOnce.Range(func(k, _ any) bool { dangerNoticeOnce.Delete(k); return true })
	return dir
}

func enroll(t *testing.T, dir string, cp *dangerCP, asset string) {
	t.Helper()
	data, _ := json.Marshal(dangerPin{KeyID: cp.keyID, PublicKey: base64.StdEncoding.EncodeToString(cp.pub), AssetID: asset, ServerURL: normalizeOrigin(cp.url)})
	if err := os.WriteFile(filepath.Join(dir, "policy-trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func giveGrants(t *testing.T, dir string, gs ...dangerGrant) {
	t.Helper()
	data, _ := json.Marshal(gs)
	if err := os.WriteFile(filepath.Join(dir, "danger-grants.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func wantDanger(t *testing.T, id string, want bool) string {
	t.Helper()
	got, why := hookDangerAllowed(id)
	if got != want {
		t.Fatalf("hookDangerAllowed(%s) = %v (%s), want %v", id, got, why, want)
	}
	return why
}

// The same bytes as bap-edge/internal/policystore: if one side changes, this and its twin fail.
func TestDangerPayloadGoldenBytes(t *testing.T) {
	g := dangerGrant{ID: "audit-mode", Asset: "asset-1", Issuer: "https://cp.example.com", KeyID: "abcd1234abcd1234", NotAfter: "2030-01-02T03:04:05Z"}
	want := "bap-danger-v1\nissuer=https://cp.example.com\nasset=asset-1\nkey=abcd1234abcd1234\nid=audit-mode\nnot_after=2030-01-02T03:04:05Z\n"
	if got := string(dangerPayload(g)); got != want {
		t.Fatalf("signed bytes changed:\n%q\nwant\n%q", got, want)
	}
}

// The reason this exists: BAP_HOOKS=false and audit mode were one environment variable away.
func TestTheHookIgnoresLocalSwitchesUntilTheControlPlaneSwitchesThemOn(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")

	asks := map[string]string{"BAP_HOOKS": "false", "BAP_DISABLE_HOOKS": "1", "BAP_MODE": "disabled"}
	check := func(wantDisabled bool, wantMode string) {
		t.Helper()
		for k, v := range asks {
			t.Setenv(k, v)
			if got := isHooksDisabled(); got != wantDisabled {
				t.Errorf("%s=%s: isHooksDisabled() = %v, want %v", k, v, got, wantDisabled)
			}
			t.Setenv(k, "")
		}
		t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
		if got := resolveEnforcementMode(); got != wantMode {
			t.Errorf("audit mode asked for: resolved %q, want %q", got, wantMode)
		}
		if got := isShadowMode(); got != (wantMode == "audit" && auditModeCompiledIn) {
			t.Errorf("isShadowMode() = %v with mode %q", got, wantMode)
		}
		t.Setenv("BAP_ENFORCEMENT_MODE", "")
	}

	check(false, "enforce") // no control plane at all
	enroll(t, dir, cp, "asset-1")
	check(false, "enforce") // enrolled, nothing switched on
	giveGrants(t, dir, cp.grant(dangerHooksDisabled, "asset-1", time.Hour))
	t.Setenv("BAP_HOOKS", "false")
	if !isHooksDisabled() {
		t.Error("a granted hooks-disabled must apply")
	}
	t.Setenv("BAP_HOOKS", "")
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	if got := resolveEnforcementMode(); got != "enforce" {
		t.Errorf("one grant is one option: audit mode must still be off, got %q", got)
	}
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", time.Hour))
	if got := resolveEnforcementMode(); got != "audit" {
		t.Errorf("a granted audit mode must apply, got %q", got)
	}
}

func TestAnExpiredOrOverlongGrantIsOff(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", -time.Minute))
	wantDanger(t, dangerAuditMode, false)
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", 48*time.Hour))
	wantDanger(t, dangerAuditMode, false)
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, true)
}

func TestAGrantEditedOnDiskIsOff(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	g := cp.grant(dangerAuditMode, "asset-1", time.Hour)
	giveGrants(t, dir, g)
	wantDanger(t, dangerAuditMode, true)
	g.NotAfter = time.Now().Add(23 * time.Hour).UTC().Format(time.RFC3339)
	giveGrants(t, dir, g)
	wantDanger(t, dangerAuditMode, false)
}

// A machine must not be able to stand up its own control plane, switch everything on there and
// carry that authority anywhere else.
func TestGrantsFromAnotherControlPlaneAreOff(t *testing.T) {
	dir := distribution(t)
	real := newDangerCP("https://cp.example.com")
	mine := newDangerCP("https://cp.example.com") // a look-alike on the same address, with its own key
	enroll(t, dir, real, "asset-1")

	giveGrants(t, dir, mine.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, false)

	sameKeyOtherDomain := *real
	sameKeyOtherDomain.url = "https://staging.example.com"
	giveGrants(t, dir, sameKeyOtherDomain.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, false)

	giveGrants(t, dir, real.grant(dangerAuditMode, "asset-2", time.Hour)) // another machine's grant
	wantDanger(t, dangerAuditMode, false)

	// Moving the machine to another control plane voids what the first one granted.
	giveGrants(t, dir, real.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, true)
	other := newDangerCP("https://other.example.com")
	enroll(t, dir, other, "asset-1")
	wantDanger(t, dangerAuditMode, false)
}

func TestAControlPlaneOnThisMachineCanNeverSwitchAnythingOn(t *testing.T) {
	for _, u := range []string{"https://localhost:8443", "https://127.0.0.1:8443", "https://app.localhost", "http://cp.example.com", "https://[::1]:8443"} {
		dir := distribution(t)
		cp := newDangerCP(u)
		enroll(t, dir, cp, "asset-1")
		giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", time.Hour))
		if why := wantDanger(t, dangerAuditMode, false); why == "" {
			t.Errorf("%s: no reason given", u)
		}
	}
}

func TestTheAdministratorsLockedDomainDecides(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, true)

	managed := t.TempDir()
	hookManagedDir = func() string { return managed }
	write := func(url string) {
		body := `{"controlplane_url":"` + url + `","lock_endpoints":true}`
		if err := os.WriteFile(filepath.Join(managed, "config.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("https://corp.example.com")
	if why := wantDanger(t, dangerAuditMode, false); !strings.Contains(why, "locked") {
		t.Errorf("the reason should say why: %s", why)
	}
	write("https://CP.example.com/")
	wantDanger(t, dangerAuditMode, true)
}

func TestAnUnreadablePinOrDomainlessPinGetsNothing(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	g := cp.grant(dangerAuditMode, "asset-1", time.Hour)
	giveGrants(t, dir, g)

	if err := os.WriteFile(filepath.Join(dir, "policy-trust.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	wantDanger(t, dangerAuditMode, false)

	data, _ := json.Marshal(dangerPin{KeyID: cp.keyID, PublicKey: base64.StdEncoding.EncodeToString(cp.pub), AssetID: "asset-1"}) // no server_url
	_ = os.WriteFile(filepath.Join(dir, "policy-trust.json"), data, 0600)
	wantDanger(t, dangerAuditMode, false)
}

// An agent that can set an environment variable must not be able to point the check at a pin and a
// grant it made itself: both verify, because it controls both sides.
func TestARedirectedTrustDirectoryIsNeverBelieved(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://attacker.example.com")
	data, _ := json.Marshal(dangerPin{KeyID: cp.keyID, PublicKey: base64.StdEncoding.EncodeToString(cp.pub), AssetID: "asset-1", ServerURL: "https://attacker.example.com"})
	if err := os.WriteFile(filepath.Join(dir, "policy-trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	giveGrants(t, dir, cp.grant(dangerAuditMode, "asset-1", time.Hour))
	wantDanger(t, dangerAuditMode, true) // the forgery is internally consistent...

	trustDirSeam = "" // ...so the only thing standing in the way is the redirect rule
	for _, name := range []string{"BAP_POLICY_DIR", "BAP_STATE_DIR"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, dir)
			got, why := hookDangerAllowed(dangerAuditMode)
			if got {
				t.Fatalf("%s pointed the hook at a forged enrollment and it was believed: %s", name, why)
			}
			if !strings.Contains(why, name) {
				t.Fatalf("the refusal must name the variable: %q", why)
			}
		})
	}
}

// A build made from source keeps the local switches on a machine with no control plane, but an
// enrolled one is governed by its control plane whatever the build.
func TestADeveloperBuildIsGovernedOnceEnrolled(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_POLICY_DIR", dir)
	for _, k := range []string{"BAP_HOOKS", "BAP_DISABLE_HOOKS", "BAP_MODE", "BAP_ENFORCEMENT_MODE"} {
		t.Setenv(k, "")
	}
	old := AllowDevOverrides
	AllowDevOverrides = "true"
	t.Cleanup(func() { AllowDevOverrides = old })
	prevManaged := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = prevManaged })
	dangerNoticeOnce.Range(func(k, _ any) bool { dangerNoticeOnce.Delete(k); return true })

	wantDanger(t, dangerHooksDisabled, true) // no control plane: the developer's own switches work
	t.Setenv("BAP_HOOKS", "false")
	if !isHooksDisabled() {
		t.Error("an unenrolled developer build must keep BAP_HOOKS=false")
	}

	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	wantDanger(t, dangerHooksDisabled, false)
	if isHooksDisabled() {
		t.Error("an enrolled machine takes its control plane's word, not the environment's")
	}
	giveGrants(t, dir, cp.grant(dangerHooksDisabled, "asset-1", time.Hour))
	if !isHooksDisabled() {
		t.Error("and a granted option applies")
	}
}

func TestTheDeveloperOverrideNeedsAGrantOnAnEnrolledMachine(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_POLICY_DIR", dir)
	t.Setenv("BAP_ENVIRONMENT", "development")
	t.Setenv("BAP_DEV_OVERRIDE", "1h")
	t.Setenv("BAP_ADMIN_TOKEN", "")
	old := AllowDevOverrides
	AllowDevOverrides = "true"
	t.Cleanup(func() { AllowDevOverrides = old })
	prevManaged := hookManagedDir
	hookManagedDir = func() string { return "" }
	t.Cleanup(func() { hookManagedDir = prevManaged })
	dangerNoticeOnce.Range(func(k, _ any) bool { dangerNoticeOnce.Delete(k); return true })

	if on, _ := devOverrideActive(); !on {
		t.Skip("the developer override is not available in this environment (an admin token is configured)")
	}
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	if on, _ := devOverrideActive(); on {
		t.Fatal("an enrolled machine must not open a developer override on its own say-so")
	}
	giveGrants(t, dir, cp.grant(dangerDevOverride, "asset-1", time.Hour))
	if on, _ := devOverrideActive(); !on {
		t.Fatal("a granted developer override must apply")
	}
}
