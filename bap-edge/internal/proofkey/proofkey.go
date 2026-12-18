// Package proofkey holds the workstation's proof-of-possession key (ADR-012).
//
// Grants are bound to this key (RFC 9449 cnf.jkt). Agents never hold it: they
// ask bapedge to sign the DPoP proof and HTTP Message Signature for a request
// (`bapedge grant present`), so a copied grant is useless without this machine.
package proofkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/jose"
	"bap-edge/internal/secretstore"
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
func Load() (ed25519.PrivateKey, error) {
	if key, _, err := loadSecure(); err == nil {
		return key, nil
	}
	return loadFrom(Path())
}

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
func LoadOrCreate() (ed25519.PrivateKey, error) {
	if key, _, err := loadSecure(); err == nil {
		// By default the key stays in the state directory too: an older bapedge, and anything else that
		// reads proof_key.json, relies on it. Only BAP_PROOFKEY_FILE=off drops it.
		if !fileCopyOff() {
			ensureFileCopy(key)
		}
		dropFileCopy(key)
		return key, nil
	}
	if fileCopyOff() {
		if _, err := os.Stat(Path()); errors.Is(err, os.ErrNotExist) {
			if _, _, gerr := vault().Get(secretService, account()); errors.Is(gerr, secretstore.ErrNotFound) {
				if _, key, err := ed25519.GenerateKey(rand.Reader); err == nil && saveSecure(key) == nil {
					return key, nil
				}
			}
		}
	}
	key, err := loadOrCreateAt(Path())
	if err != nil {
		return nil, err
	}
	// The key came from the file, or was just made there. Keep a copy in the credential store, unless
	// the store already holds something: a value that is there but unreadable is never overwritten.
	if _, _, gerr := vault().Get(secretService, account()); errors.Is(gerr, secretstore.ErrNotFound) {
		if saveSecure(key) == nil {
			dropFileCopy(key)
		}
	}
	return key, nil
}

const (
	secretService = "bap-edge"
	secretAccount = "proof-key"
)

// secrets replaces the credential store in a test; nil means the real one.
var secrets *secretstore.Store

// vault is where the proof key is kept first: the workstation's credential store, except when there must
// not be one. Under `go test`, and for a state directory inside the temp folder (a throwaway one, such as
// a test's), the chain is empty: such a key must never reach, or be found in, the developer's real store.
func vault() *secretstore.Store {
	if secrets != nil {
		return secrets
	}
	if sandboxed() {
		return secretstore.New()
	}
	return secretstore.Default()
}

// sandboxed is true when this run is not the workstation's real installation: under `go test`, with any
// explicit BAP_STATE_DIR (every test and CI run sets one), or with a state directory in the temp folder.
// A sandbox keeps its key in its own state directory only and never touches the credential store.
// A real installation that sets BAP_STATE_DIR itself opts back in with BAP_PROOFKEY_STORE=os.
func sandboxed() bool {
	if testing.Testing() {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("BAP_PROOFKEY_STORE")), "os") {
		return inTempDir(state.Dir())
	}
	return os.Getenv("BAP_STATE_DIR") != "" || inTempDir(state.Dir())
}

// account names this state directory's key. Every state directory is its own enrollment with its own key,
// so the credential store keeps one entry for each, never one shared by all of them.
func account() string {
	dir := filepath.Clean(state.Dir())
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	sum := sha256.Sum256([]byte(strings.ToLower(dir)))
	return secretAccount + ":" + hex.EncodeToString(sum[:6])
}

func inTempDir(dir string) bool {
	tmp, err1 := filepath.Abs(os.TempDir())
	d, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(tmp, d)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ensureFileCopy writes the state directory's copy of a key that is held in the credential store, when
// there is none. It never replaces an existing file.
func ensureFileCopy(key ed25519.PrivateKey) {
	path := Path()
	if _, err := os.Stat(path); err == nil {
		return
	}
	raw, _ := json.MarshalIndent(stored{
		Kty: "OKP", Crv: "Ed25519",
		X:       base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		D:       base64.RawURLEncoding.EncodeToString(key.Seed()),
		Created: time.Now().UTC(),
	}, "", "  ")
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_, werr := f.Write(raw)
		if cerr := f.Close(); werr != nil || cerr != nil {
			_ = os.Remove(path)
		}
	}
}

func loadSecure() (ed25519.PrivateKey, string, error) {
	v, from, err := vault().Get(secretService, account())
	if err != nil {
		return nil, "", err
	}
	seed, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, from, fmt.Errorf("the proof key in %s is malformed", from)
	}
	return ed25519.NewKeyFromSeed(seed), from, nil
}

func saveSecure(key ed25519.PrivateKey) error {
	_, err := vault().Set(secretService, account(), base64.RawURLEncoding.EncodeToString(key.Seed()))
	return err
}

// fileCopyOff is the opt-in to keep the key out of the state directory once it is in a credential store.
// It is off by default because an older bapedge on the same machine reads only the file.
func fileCopyOff() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("BAP_PROOFKEY_FILE")))
	return v == "off" || v == "0" || v == "false"
}

// dropFileCopy removes the key file when asked to, and only when the credential store holds the same key.
func dropFileCopy(key ed25519.PrivateKey) {
	if !fileCopyOff() {
		return
	}
	if fileKey, err := loadFrom(Path()); err == nil && fileKey.Equal(key) {
		_ = os.Remove(Path())
	}
}

// Location says where the proof key is kept, for status and for the people reading it.
func Location() string {
	if _, from, err := loadSecure(); err == nil {
		if _, ferr := os.Stat(Path()); ferr == nil {
			return from + ", and a copy in " + Path() + " that an older bapedge reads"
		}
		return from
	}
	if _, err := os.Stat(Path()); err == nil {
		return "file " + Path() + " (no credential store holds it)"
	}
	return "none"
}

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
	// Sign with RFC 9421 when the request carries a body, extra headers, or query parameters
	// (RFC 9449 DPoP strips query parameters from htu).
	if len(components) == 3 && !strings.Contains(uri, "?") {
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
