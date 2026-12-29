package layers

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
)

// signingPrefix keeps a layer signature from being passed off as any other signature by the same key.
const signingPrefix = "bap-layer-v1\n"

// SignedLayer is a layer as it travels. The signature covers the payload exactly as received.
type SignedLayer struct {
	Payload   []byte `json:"payload"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

// Seal checks and signs a layer.
func Seal(l Layer, key ed25519.PrivateKey, keyID string) (SignedLayer, error) {
	if err := l.Check(); err != nil {
		return SignedLayer{}, err
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return SignedLayer{}, err
	}
	signature := ed25519.Sign(key, append([]byte(signingPrefix), payload...))
	return SignedLayer{Payload: payload, KeyID: keyID, Signature: signature}, nil
}

// Open verifies a signed layer. Anything wrong with it, a field this version does not know included,
// makes it "unsigned", which the evaluator denies.
func Open(s SignedLayer, pub ed25519.PublicKey) Slot {
	l, err := open(s, pub)
	if err != nil {
		return Slot{Problem: "unsigned"}
	}
	return Slot{Layer: l}
}

func open(s SignedLayer, pub ed25519.PublicKey) (*Layer, error) {
	var l Layer
	if err := openSigned(signingPrefix, s, pub, &l); err != nil {
		return nil, err
	}
	return &l, l.Check()
}

// openSigned verifies the payload as received, then decodes all of it into v.
func openSigned(prefix string, s SignedLayer, pub ed25519.PublicKey, v any) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, append([]byte(prefix), s.Payload...), s.Signature) {
		return errors.New("bad signature")
	}
	dec := json.NewDecoder(bytes.NewReader(s.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the payload")
	}
	return nil
}
