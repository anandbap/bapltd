package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
	"bap-edge/pkg/version"
)

func TestPermittedGatewayURL(t *testing.T) {
	if version.DevOverridesAllowed() {
		t.Skip("a developer build keeps the requested gateway")
	}
	state.ResetForTesting()
	t.Cleanup(state.ResetForTesting)
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	const mine, local = "https://mine.example.com", "http://127.0.0.1:8081"
	check := func(name, requested, want string) {
		t.Helper()
		if got := PermittedGatewayURL(requested); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	check("not enrolled", mine, mine)

	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	store := policystore.New(policystore.DefaultPolicyDir())
	if err := store.PinKey(hex.EncodeToString(sum[:8]), base64.StdEncoding.EncodeToString(pub), "asset-1", ""); err != nil {
		t.Fatal(err)
	}
	check("enrolled, none set, remote", mine, "")
	check("enrolled, none set, local", local, local)

	const admin = "https://gateway.corp.example.com"
	write := func(url, signedURL string) {
		data, _ := json.Marshal(policystore.Gateway{URL: url,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, policystore.GatewayPayload("asset-1", signedURL)))})
		if err := os.WriteFile(filepath.Join(store.Directory(), "gateway.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(admin, admin)
	check("administrator's gateway wins", local, admin)
	check("nothing requested", "", admin)
	write(mine, admin) // edited by hand: the signature no longer matches
	check("edited cache", mine, "")
}
