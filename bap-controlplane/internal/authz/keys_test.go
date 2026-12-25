package authz

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func testKeys() Keys {
	pad := func(name string) string { return name + strings.Repeat("-", minKeyLength) }
	return Keys{Grant: pad("grant"), Workstation: pad("workstation"), SVID: pad("svid"), Internal: pad("internal")}
}

// The point of separate keys: knowing BAP_SECRET_KEY no longer forges anything.
func TestSeparateKeysRefuseTheSharedSecret(t *testing.T) {
	const secret = "the-shared-secret-long-enough-for-a-pilot"
	derived := NewTokenMinter(secret, time.Minute)
	agent := &types.RegisteredAgent{AgentID: "a", AppID: "app", Status: types.StatusActive, PermittedScopes: []string{"*"}}
	token, _, _, err := derived.MintGrant(agent, "", nil, "s", "repo:read", "/repo", nil, "v1", "")
	if err != nil {
		t.Fatal(err)
	}
	separate := NewTokenMinterWithKeys(secret, testKeys(), time.Minute)
	if _, err := separate.Verify(token); err == nil {
		t.Fatal("a grant signed with a key derived from the shared secret was accepted")
	}
	if separate.DeriveKey("x") == derived.DeriveKey("x") {
		t.Fatal("internal values are still keyed from the shared secret")
	}
	if separate.CheckpointIdentity() != derived.CheckpointIdentity() {
		t.Fatal("an existing database would be refused after switching")
	}
	mine, _, _, err := separate.MintGrant(agent, "", nil, "s", "repo:read", "/repo", nil, "v1", "")
	if err != nil {
		t.Fatal(err)
	}
	// Nodes of a cluster also share the authority epoch.
	other := NewTokenMinterWithKeys(secret, testKeys(), time.Minute)
	other.authorityEpoch = separate.authorityEpoch
	if _, err := other.Verify(mine); err != nil {
		t.Fatalf("another node with the same keys refused the grant: %v", err)
	}

	// During the switch, the old secret keeps live grants verifiable.
	separate.AddPreviousSecret(secret)
	separate.authorityEpoch = derived.authorityEpoch // restored from the database after the restart
	if _, err := separate.Verify(token); err != nil {
		t.Fatalf("overlap: %v", err)
	}
}

func TestLoadKeys(t *testing.T) {
	want := testKeys()
	dir := t.TempDir()
	for name, v := range map[string]string{"grant": want.Grant, "workstation": want.Workstation, "svid": want.SVID, "internal": want.Internal} {
		if err := os.WriteFile(filepath.Join(dir, name+".key"), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"BAP_KEY_DIR": dir}
	get := func(k string) string { return env[k] }
	if got, err := LoadKeys(get); err != nil || *got != want {
		t.Fatalf("from files: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "svid.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeys(get); err == nil {
		t.Fatal("a missing key was accepted")
	}

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret/data/bap" || r.Header.Get("X-Vault-Token") != "t0ken" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"data":{"grant":"` + want.Grant + `","workstation":"` + want.Workstation + `","svid":"` + want.SVID + `","internal":"` + want.Internal + `"}}}`))
	}))
	defer vault.Close()
	tokenFile := filepath.Join(dir, "vault-token")
	if err := os.WriteFile(tokenFile, []byte("t0ken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env = map[string]string{"BAP_VAULT_ADDR": vault.URL, "BAP_VAULT_KEY_PATH": "secret/data/bap", "BAP_VAULT_TOKEN_FILE": tokenFile}
	if got, err := LoadKeys(get); err != nil || *got != want {
		t.Fatalf("from vault: %v", err)
	}
	env["BAP_VAULT_ADDR"] = "http://vault.example.test:8200"
	if _, err := LoadKeys(get); err == nil {
		t.Fatal("a vault over plain http on the network was accepted")
	}
}

// Rotating the grant key keeps live grants verifiable, with ML-DSA grants too.
func TestAPreviousGrantKeyStillVerifies(t *testing.T) {
	const secret = "the-shared-secret-long-enough-for-a-pilot"
	agent := &types.RegisteredAgent{AgentID: "a", AppID: "app", Status: types.StatusActive, PermittedScopes: []string{"*"}}
	for _, alg := range []string{jose.AlgEdDSA, jose.AlgMLDSA65} {
		before := NewTokenMinterWithKeys(secret, testKeys(), time.Minute)
		if err := before.SetGrantSignature(alg); err != nil {
			t.Skip(err)
		}
		token, _, _, err := before.MintGrant(agent, "", nil, "s", "repo:read", "/repo", nil, "v1", "")
		if err != nil {
			t.Fatal(err)
		}
		next := testKeys()
		next.PreviousGrant, next.Grant = next.Grant, "rotated"+next.Grant
		after := NewTokenMinterWithKeys(secret, next, time.Minute)
		if err := after.SetGrantSignature(alg); err != nil {
			t.Fatal(err)
		}
		after.authorityEpoch = before.authorityEpoch
		if _, err := after.Verify(token); err == nil {
			t.Fatalf("%s: verified without the previous key", alg)
		}
		after.AddPreviousKeys(next)
		if _, err := after.Verify(token); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
}
