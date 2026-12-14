package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// hostProofHeader carries proof that this machine holds the key its workstation credential is bound
// to (cnf.jkt). The control plane refuses a bound credential without it. This module has no
// dependencies, so it signs the RFC 9449 proof itself from the key bapedge enrolled.
const hostProofHeader = "X-BAP-Host-Proof"

// setHostProof adds the proof for a credential bound to the key in the state directory. It does
// nothing for any other value: the control plane decides what an unproven request may do.
func setHostProof(h http.Header, method string, target *url.URL, token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var bound struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if json.Unmarshal(payload, &bound) != nil || bound.Cnf.JKT == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(hookStateDir(), "proof_key.json"))
	if err != nil {
		return nil
	}
	var stored struct {
		D string `json:"d"`
	}
	if json.Unmarshal(raw, &stored) != nil {
		return nil
	}
	seed, err := base64.RawURLEncoding.DecodeString(stored.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil
	}
	key := ed25519.NewKeyFromSeed(seed)
	b64 := base64.RawURLEncoding.EncodeToString
	x := b64(key.Public().(ed25519.PublicKey))
	// RFC 7638: the thumbprint is over the required members in lexical order.
	thumb := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	if b64(thumb[:]) != bound.Cnf.JKT {
		return nil
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return err
	}
	ath := sha256.Sum256([]byte(token))
	header, err := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "EdDSA",
		"jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": x}})
	if err != nil {
		return err
	}
	claims, err := json.Marshal(map[string]any{"jti": b64(jti), "htm": method,
		"htu": target.Scheme + "://" + target.Host + target.EscapedPath(), "iat": time.Now().Unix(), "ath": b64(ath[:])})
	if err != nil {
		return err
	}
	input := b64(header) + "." + b64(claims)
	h.Set(hostProofHeader, input+"."+b64(ed25519.Sign(key, []byte(input))))
	return nil
}
