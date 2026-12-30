package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-layers"
)

// dangerCP signs layers the way the control plane does.
type dangerCP struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	keyID string
	url   string
}

func newDangerCP(url string) *dangerCP {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256(pub)
	return &dangerCP{pub: pub, priv: priv, keyID: hex.EncodeToString(sum[:8]), url: url}
}

// switches caches layers for asset whose Realm allows exactly the options in on.
func (c *dangerCP) switches(t *testing.T, dir, asset string, ttl time.Duration, on ...string) {
	t.Helper()
	expires := time.Now().Add(ttl)
	realm := layers.Baseline("r")
	realm.Version, realm.ExpiresAt = 1, expires
	for _, id := range on {
		rule := realm.Rules[id]
		rule.Level = layers.Allow
		realm.Rules[id] = rule
	}
	b := layers.Bundle{}
	for _, l := range []layers.Layer{realm, {Node: "e", Kind: layers.KindEnclave, Parent: "r", Version: 1, ExpiresAt: expires}} {
		signed, err := layers.Seal(l, c.priv, c.keyID)
		if err != nil {
			t.Fatal(err)
		}
		b.Layers = append(b.Layers, signed)
	}
	m, err := layers.SealMembership(layers.Membership{Asset: asset, Realm: "r", Enclave: "e", Version: 1, ExpiresAt: expires}, c.priv, c.keyID)
	if err != nil {
		t.Fatal(err)
	}
	b.Membership = &m
	writeLayers(t, dir, b)
}

func writeLayers(t *testing.T, dir string, b layers.Bundle) {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy-layers.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// distribution is a released build with its own empty state and no managed configuration.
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
	data, _ := json.Marshal(dangerPin{PublicKey: base64.StdEncoding.EncodeToString(cp.pub), AssetID: asset, ServerURL: normalizeOrigin(cp.url)})
	if err := os.WriteFile(filepath.Join(dir, "policy-trust.json"), data, 0600); err != nil {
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

// The reason this exists: BAP_HOOKS=false and audit mode were one environment variable away.
func TestTheHookIgnoresLocalSwitchesUntilTheLayersAllowThem(t *testing.T) {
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
	check(false, "enforce") // enrolled, no layers yet
	cp.switches(t, dir, "asset-1", time.Hour)
	check(false, "enforce") // layers that allow nothing

	cp.switches(t, dir, "asset-1", time.Hour, dangerHooksDisabled)
	t.Setenv("BAP_HOOKS", "false")
	if !isHooksDisabled() {
		t.Error("an allowed hooks-disabled must apply")
	}
	t.Setenv("BAP_HOOKS", "")
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	if got := resolveEnforcementMode(); got != "enforce" {
		t.Errorf("one switch is one option: audit mode must still be off, got %q", got)
	}
	cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
	if got := resolveEnforcementMode(); got != "audit" {
		t.Errorf("an allowed audit mode must apply, got %q", got)
	}
}

func TestExpiredEditedOrForeignLayersSwitchNothingOn(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")

	cp.switches(t, dir, "asset-1", -time.Minute, dangerAuditMode)
	wantDanger(t, dangerAuditMode, false)
	cp.switches(t, dir, "asset-2", time.Hour, dangerAuditMode) // another machine's layers
	wantDanger(t, dangerAuditMode, false)
	// A look-alike on the same address, with its own key.
	newDangerCP("https://cp.example.com").switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
	wantDanger(t, dangerAuditMode, false)

	cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
	wantDanger(t, dangerAuditMode, true)
	if err := os.WriteFile(filepath.Join(dir, "policy-layers.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	wantDanger(t, dangerAuditMode, false)
}

func TestAControlPlaneOnThisMachineCanNeverSwitchAnythingOn(t *testing.T) {
	for _, u := range []string{"https://localhost:8443", "https://127.0.0.1:8443", "https://app.localhost", "http://cp.example.com", "https://[::1]:8443"} {
		dir := distribution(t)
		cp := newDangerCP(u)
		enroll(t, dir, cp, "asset-1")
		cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
		if why := wantDanger(t, dangerAuditMode, false); why == "" {
			t.Errorf("%s: no reason given", u)
		}
	}
}

func TestTheAdministratorsLockedDomainDecides(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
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
	cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)

	if err := os.WriteFile(filepath.Join(dir, "policy-trust.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	wantDanger(t, dangerAuditMode, false)

	data, _ := json.Marshal(dangerPin{PublicKey: base64.StdEncoding.EncodeToString(cp.pub), AssetID: "asset-1"}) // no server_url
	_ = os.WriteFile(filepath.Join(dir, "policy-trust.json"), data, 0600)
	wantDanger(t, dangerAuditMode, false)
}

// An agent that can set an environment variable must not be able to point the check at a pin and
// layers it made itself: both verify, because it controls both sides.
func TestARedirectedTrustDirectoryIsNeverBelieved(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://attacker.example.com")
	enroll(t, dir, cp, "asset-1")
	cp.switches(t, dir, "asset-1", time.Hour, dangerAuditMode)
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

// developerBuild is a build from source with its policy directory in dir.
func developerBuild(t *testing.T) string {
	t.Helper()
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
	return dir
}

// A build made from source keeps the local switches on a machine with no control plane, but an
// enrolled one is governed by its control plane whatever the build.
func TestADeveloperBuildIsGovernedOnceEnrolled(t *testing.T) {
	dir := developerBuild(t)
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
	cp.switches(t, dir, "asset-1", time.Hour, dangerHooksDisabled)
	if !isHooksDisabled() {
		t.Error("and an allowed option applies")
	}
}

func TestADistributionBuildHasNoDeveloperOverride(t *testing.T) {
	dir := distribution(t)
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	cp.switches(t, dir, "asset-1", time.Hour, dangerDevOverride)
	wantDanger(t, dangerDevOverride, false)
}

func TestTheDeveloperOverrideNeedsTheLayersOnAnEnrolledMachine(t *testing.T) {
	dir := developerBuild(t)
	t.Setenv("BAP_ENVIRONMENT", "development")
	t.Setenv("BAP_DEV_OVERRIDE", "1h")
	t.Setenv("BAP_ADMIN_TOKEN", "")

	if on, _ := devOverrideActive(); !on {
		t.Skip("the developer override is not available in this environment (an admin token is configured)")
	}
	cp := newDangerCP("https://cp.example.com")
	enroll(t, dir, cp, "asset-1")
	if on, _ := devOverrideActive(); on {
		t.Fatal("an enrolled machine must not open a developer override on its own say-so")
	}
	cp.switches(t, dir, "asset-1", time.Hour, dangerDevOverride)
	if on, _ := devOverrideActive(); !on {
		t.Fatal("an allowed developer override must apply")
	}
}
