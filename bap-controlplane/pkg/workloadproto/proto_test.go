package workloadproto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
)

func keys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.Signer{"ed25519": ed, "p256": ec}
}

func TestTokenBindsKindKeyAndPayload(t *testing.T) {
	for name, key := range keys(t) {
		t.Run(name, func(t *testing.T) {
			der, err := MarshalPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			public, err := ParsePublicKey(der)
			if err != nil {
				t.Fatal(err)
			}
			token, err := Sign(key, KindCallProof, CallProof{InstanceID: "i-1"})
			if err != nil {
				t.Fatal(err)
			}
			var proof CallProof
			if err := Open(public, KindCallProof, token, &proof); err != nil || proof.InstanceID != "i-1" {
				t.Fatalf("open: %v %+v", err, proof)
			}
			if Open(public, KindGrant, token, &proof) == nil {
				t.Error("token verified as another kind")
			}
			for other, otherKey := range keys(t) {
				if Open(otherKey.Public(), KindCallProof, token, &proof) == nil {
					t.Errorf("token verified with a different %s key", other)
				}
			}
			forged, err := Sign(key, KindCallProof, CallProof{InstanceID: "i-2"})
			if err != nil {
				t.Fatal(err)
			}
			body, _, _ := strings.Cut(forged, ".")
			_, signature, _ := strings.Cut(token, ".")
			for _, bad := range []string{body + "." + signature, token + "A", "x", "", body + "."} {
				if Open(public, KindCallProof, bad, &proof) == nil {
					t.Errorf("accepted %q", bad)
				}
			}
		})
	}
}

func TestUnsupportedKeysAreRefused(t *testing.T) {
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(weak, KindGrant, Grant{}); err == nil {
		t.Fatal("signed with an unsupported curve")
	}
}
