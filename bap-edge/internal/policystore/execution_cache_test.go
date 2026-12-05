package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExecutionCacheStillRequiresSignedLeaseAndFreshState(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		age, lease            time.Duration
		foreign, tamper, kill bool
		want                  bool
	}{
		{name: "fresh signed lease", lease: time.Hour, want: true},
		{name: "stale", age: 6 * time.Second, lease: time.Hour},
		{name: "future sync", age: -time.Hour, lease: time.Hour},
		{name: "expired lease", lease: -time.Minute},
		{name: "unleased"},
		{name: "foreign endpoint", lease: time.Hour, foreign: true},
		{name: "tampered policy", lease: time.Hour, tamper: true},
		{name: "kill switch", lease: time.Hour, kill: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			store := New(t.TempDir())
			if err := store.PinEnrollment("fixture", base64.StdEncoding.EncodeToString(pub), "asset", "https://fixture.invalid"); err != nil {
				t.Fatal(err)
			}
			b := Bundle{Version: 1, PolicyCedar: testCedar, AssetID: "asset", SigAlg: "ed25519", KeyID: "fixture", KillSwitch: tc.kill}
			if tc.lease != 0 {
				b.ValidUntil = time.Now().Add(tc.lease).UTC().Format(time.RFC3339)
			}
			b.Digest = ComputeDigest(b.PolicyCedar, "")
			payload := canonicalPayload(b.AssetID, b.Version, b.Digest, b.KillSwitch, false, "", false, "", nil...)
			if b.ValidUntil != "" {
				payload = append(payload, []byte("valid_until="+b.ValidUntil+"\n")...)
			}
			b.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
			if err := store.Accept(b); err != nil {
				t.Fatal(err)
			}
			if tc.age != 0 {
				st, err := store.LoadState()
				if err != nil {
					t.Fatal(err)
				}
				st.LastSync = time.Now().Add(-tc.age)
				raw, _ := json.Marshal(st)
				if err := os.WriteFile(filepath.Join(store.Directory(), "policy-state.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := store.writeSignedRecord(st); err != nil {
					t.Fatal(err)
				}
			}
			if tc.tamper {
				_ = os.WriteFile(filepath.Join(store.Directory(), "policy.cedar"), []byte("permit(principal,action,resource); // tampered"), 0600)
			}
			server := "https://fixture.invalid"
			if tc.foreign {
				server = "https://other.invalid"
			}
			if _, _, ok := store.FreshExecutionPolicy(server); ok != tc.want {
				t.Fatalf("cache accepted=%t want=%t", ok, tc.want)
			}
		})
	}
}
