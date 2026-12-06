// Package proofkey holds the workstation's proof-of-possession key (ADR-012).
//
// Grants are bound to this key (RFC 9449 cnf.jkt). Agents never hold it: they
// ask bapedge to sign the DPoP proof and HTTP Message Signature for a request
// (`bapedge grant present`), so a copied grant is useless without this machine.
package proofkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/jose"
	"bap-edge/internal/state"
)

const fileName = "proof_key.json"

type stored struct {
	Kty     string    `json:"kty"`
	Crv     string    `json:"crv"`
	X       string    `json:"x"`
	D       string    `json:"d"`
	Created time.Time `json:"created"`
}

// Path is where the key is kept: in the state directory, readable by the
// owner only.
func Path() string { return filepath.Join(state.Dir(), fileName) }

// Load returns the key, or an error when there is none.
func Load() (ed25519.PrivateKey, error) { return loadFrom(Path()) }

func loadFrom(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("no proof key: run `bapedge login` or `bapedge register` first")
		}
		return nil, err
	}
	var s stored
	if err := json.Unmarshal(raw, &s); err != nil || s.Kty != "OKP" || s.Crv != "Ed25519" {
		return nil, fmt.Errorf("proof key %s is malformed", path)
	}
	seed, err := base64.RawURLEncoding.DecodeString(s.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("proof key %s is malformed", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadOrCreate returns the key, creating it on first use. Enrollment calls
// it, so a re-login keeps the key grants are already bound to.
func LoadOrCreate() (ed25519.PrivateKey, error) { return loadOrCreateAt(Path()) }

func loadOrCreateAt(path string) (ed25519.PrivateKey, error) {
	if key, err := loadFrom(path); err == nil {
		return key, nil
	} else if _, statErr := os.Stat(path); statErr == nil {
		return nil, err // present but unreadable: never silently replace it
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, _ := json.MarshalIndent(stored{
		Kty: "OKP", Crv: "Ed25519",
		X:       base64.RawURLEncoding.EncodeToString(pub),
		D:       base64.RawURLEncoding.EncodeToString(key.Seed()),
		Created: time.Now().UTC(),
	}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) { // another process created it first
			return loadFrom(path)
		}
		return nil, err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return key, nil
}

// PublicKeyB64 is the enrollment form of the public key: standard base64 of
// the raw 32-byte Ed25519 key.
func PublicKeyB64(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

// JKT is the RFC 7638 thumbprint grants carry in cnf.jkt.
func JKT(key ed25519.PrivateKey) string {
	jwk, _ := jose.PublicJWK(key.Public())
	return jwk.Kid
}

// Headers returns what an agent adds to a request to present token: the
// Authorization and DPoP headers and, when the request has a body or signed
// headers, Content-Digest and an RFC 9421 signature over them. signed names
// extra request headers (with their values in h) the receiver acts on, such
// as X-BAP-Target-URL.
func Headers(key ed25519.PrivateKey, method, uri, token string, body []byte, h map[string]string, now time.Time) (map[string]string, error) {
	out := map[string]string{"Authorization": "DPoP " + token}
	proof, err := jose.NewDPoP(key, method, uri, token, now)
	if err != nil {
		return nil, err
	}
	out["DPoP"] = proof
	components := []string{"@method", "@target-uri", "authorization"}
	if len(body) > 0 {
		out["Content-Digest"] = jose.ContentDigest(body)
		components = append(components, "content-digest")
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)
	components = append(components, names...)
	if len(components) == 3 {
		return out, nil
	}
	hdr := http.Header{}
	for k, v := range out {
		hdr.Set(k, v)
	}
	for k, v := range h {
		hdr.Set(k, v)
	}
	input, sig, err := jose.SignRequest(key, JKT(key), method, uri, hdr, components, now)
	if err != nil {
		return nil, err
	}
	out["Signature-Input"], out["Signature"] = input, sig
	return out, nil
}
