package layers

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"testing"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func sealed(t *testing.T, key ed25519.PrivateKey) SignedLayer {
	t.Helper()
	s, err := Seal(*realmLayer(Baseline("r").Rules), key, "k1")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func unsigned(t *testing.T, name string, got Slot) {
	t.Helper()
	if got.Problem != "unsigned" || got.Layer != nil {
		t.Errorf("%s: got %+v", name, got)
	}
}

func TestSealThenOpen(t *testing.T) {
	pub, key := keys(t)
	want := *realmLayer(Baseline("r").Rules)
	want.Exceptions = []Exception{exception(ControlGitPush, "e", Allow)}
	s, err := Seal(want, key, "k1")
	if err != nil || s.KeyID != "k1" {
		t.Fatal(s.KeyID, err)
	}
	got := Open(s, pub)
	if got.Problem != "" || got.Layer == nil || !reflect.DeepEqual(*got.Layer, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestSealRefusesBadLayer(t *testing.T) {
	_, key := keys(t)
	if _, err := Seal(Layer{Kind: KindRealm}, key, "k1"); err == nil {
		t.Fatal("sealed a layer that names no node")
	}
}

func TestTamperedPayloadIsUnsigned(t *testing.T) {
	pub, key := keys(t)
	s := sealed(t, key)
	s.Payload = bytes.Replace(s.Payload, []byte(`"deny"`), []byte(`"allow"`), 1)
	unsigned(t, "payload", Open(s, pub))
	unsigned(t, "empty", Open(SignedLayer{}, pub))
}

func TestWrongKeyIsUnsigned(t *testing.T) {
	_, key := keys(t)
	other, _ := keys(t)
	unsigned(t, "other key", Open(sealed(t, key), other))
	unsigned(t, "no key", Open(sealed(t, key), nil))
}

// signed puts a good signature on any payload, as a faulty or newer signer would.
func signed(key ed25519.PrivateKey, payload string) SignedLayer {
	return SignedLayer{Payload: []byte(payload), Signature: ed25519.Sign(key, []byte(signingPrefix+payload))}
}

const goodPayload = `{"node":"r","kind":"realm","version":1,"expires_at":"2027-01-01T00:00:00Z"`

func TestUnknownFieldIsUnsigned(t *testing.T) {
	pub, key := keys(t)
	if got := Open(signed(key, goodPayload+`}`), pub); got.Problem != "" {
		t.Fatalf("control case: %+v", got)
	}
	unsigned(t, "field", Open(signed(key, goodPayload+`,"allow_everything":true}`), pub))
	unsigned(t, "trailing data", Open(signed(key, goodPayload+`}{}`), pub))
}

func TestUnknownLevelOrModeIsUnsigned(t *testing.T) {
	pub, key := keys(t)
	for _, rule := range []string{`{"level":"maybe"}`, `{"level":"allow","mode":"open"}`, `{}`} {
		unsigned(t, rule, Open(signed(key, goodPayload+`,"rules":{"git-push":`+rule+`}}`), pub))
	}
}
