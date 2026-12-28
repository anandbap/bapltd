package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
	"bap-edge/pkg/version"
)

func TestReleaseBuildOnEnrolledMachineIgnoresCallerPolicy(t *testing.T) {
	state.ResetForTesting()
	t.Cleanup(state.ResetForTesting)
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	original := version.AllowDevOverrides
	t.Cleanup(func() { version.AllowDevOverrides = original })
	check := func(name, want string) {
		t.Helper()
		if got := permittedPolicyPath("mine.cedar"); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}

	version.AllowDevOverrides = "false"
	check("release, not enrolled", "mine.cedar")

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	if err := policystore.New("").PinKey(hex.EncodeToString(sum[:8]), base64.StdEncoding.EncodeToString(pub), "", ""); err != nil {
		t.Fatal(err)
	}
	check("release, enrolled", "")

	// Only a build made with -tags devoverride is a dev build; the variable alone does not make one.
	version.AllowDevOverrides = "true"
	want := ""
	if version.DevOverridesAllowed() {
		want = "mine.cedar"
	}
	check("override variable on, enrolled", want)
}
