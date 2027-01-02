// Package jose implements the parts of JOSE and HTTP request signing that BAP
// grants use, with the standard library only:
//
//   - JWS compact serialization (RFC 7515) with EdDSA (RFC 8037), ES256 and
//     ML-DSA-65 (RFC 9964). ML-DSA is not accepted in DPoP proofs or HTTP
//     Message Signatures
//   - JSON Web Keys and key sets (RFC 7517) and JWK thumbprints (RFC 7638)
//   - DPoP proofs (RFC 9449)
//   - HTTP Message Signatures (RFC 9421) over a fixed component set, with
//     Content-Digest (RFC 9530)
//
// The same file is copied into bap-gateway/internal/jose and
// bap-edge/internal/jose. tests/test_jose_copies_match.py keeps the copies
// identical; jose_test.go pins shared test vectors.
//
// Symmetric algorithms and "none" are never accepted: a verifier picks the
// algorithm from the key it trusts and rejects any token that names another.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Algorithm names.
const (
	AlgEdDSA = "EdDSA"
	AlgES256 = "ES256"
	// AlgMLDSA65 is post-quantum ML-DSA-65 (RFC 9964), with an empty context.
	AlgMLDSA65 = "ML-DSA-65"
)

// Token types (the JWS "typ" header).
const (
	TypAccessToken = "at+jwt"         // RFC 9068
	TypDPoP        = "dpop+jwt"       // RFC 9449
	TypStatusList  = "statuslist+jwt" // Token Status List
	TypIdentity    = "bap-id+jwt"     // who a program is; it permits nothing by itself
)

var b64 = base64.RawURLEncoding

// ErrSignature means a signature did not verify.
var ErrSignature = errors.New("jose: signature verification failed")

// ---------------------------------------------------------------------------
// Keys

// JWK is a public JSON Web Key. Only OKP/Ed25519, EC/P-256 and AKP/ML-DSA-65
// are supported.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Pub string `json:"pub,omitempty"` // AKP public key
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicJWK returns the public JWK of an Ed25519, P-256 or ML-DSA-65 public
// key, with kid set to its RFC 7638 thumbprint.
func PublicJWK(pub crypto.PublicKey) (JWK, error) {
	var k JWK
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if len(p) != ed25519.PublicKeySize {
			return JWK{}, errors.New("jose: invalid Ed25519 public key")
		}
		k = JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(p), Alg: AlgEdDSA}
	case *ecdsa.PublicKey:
		if p.Curve != elliptic.P256() {
			return JWK{}, errors.New("jose: only P-256 EC keys are supported")
		}
		raw, err := p.ECDH()
		if err != nil {
			return JWK{}, fmt.Errorf("jose: invalid P-256 key: %w", err)
		}
		pt := raw.Bytes() // 0x04 || X || Y
		k = JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(pt[1:33]), Y: b64.EncodeToString(pt[33:65]), Alg: AlgES256}
	case *mldsa.PublicKey:
		if p == nil || p.Parameters() != mldsa.MLDSA65() {
			return JWK{}, errors.New("jose: only ML-DSA-65 keys are supported")
		}
		k = JWK{Kty: "AKP", Pub: b64.EncodeToString(p.Bytes()), Alg: AlgMLDSA65}
	default:
		return JWK{}, fmt.Errorf("jose: unsupported public key type %T", pub)
	}
	kid, err := k.Thumbprint()
	if err != nil {
		return JWK{}, err
	}
	k.Kid = kid
	return k, nil
}

// PublicKey returns the crypto public key of the JWK.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := b64.Strict().DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("jose: invalid OKP key")
		}
		return ed25519.PublicKey(x), nil
	case k.Kty == "EC" && k.Crv == "P-256":
		x, errX := b64.Strict().DecodeString(k.X)
		y, errY := b64.Strict().DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jose: invalid EC key")
		}
		pt := append(append([]byte{4}, x...), y...)
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil, errors.New("jose: EC point is not on P-256")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case k.Kty == "AKP" && k.Alg == AlgMLDSA65:
		// An AKP key is meaningless without "alg", so RFC 9964 requires it.
		raw, err := b64.Strict().DecodeString(k.Pub)
		if err != nil {
			return nil, errors.New("jose: invalid AKP key")
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return nil, errors.New("jose: invalid AKP key")
		}
		return pub, nil
	}
	return nil, fmt.Errorf("jose: unsupported key type %s/%s", k.Kty, k.Crv)
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint, base64url encoded.
func (k JWK) Thumbprint() (string, error) {
	var canonical string
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		canonical = `{"crv":"Ed25519","kty":"OKP","x":"` + k.X + `"}`
	case k.Kty == "EC" && k.Crv == "P-256":
		canonical = `{"crv":"P-256","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`
	case k.Kty == "AKP" && k.Alg == AlgMLDSA65:
		canonical = `{"alg":"ML-DSA-65","kty":"AKP","pub":"` + k.Pub + `"}`
	default:
		return "", fmt.Errorf("jose: unsupported key type %s/%s", k.Kty, k.Crv)
	}
	if _, err := k.PublicKey(); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return b64.EncodeToString(sum[:]), nil
}

// Find returns the key with the given kid.
func (s JWKS) Find(kid string) (JWK, bool) {
	for _, k := range s.Keys {
		if k.Kid == kid {
			return k, true
		}
	}
	return JWK{}, false
}

func algFor(pub crypto.PublicKey) (string, error) {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		return AlgEdDSA, nil
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P256() {
			return AlgES256, nil
		}
	case *mldsa.PublicKey:
		if p != nil && p.Parameters() == mldsa.MLDSA65() {
			return AlgMLDSA65, nil
		}
	}
	return "", fmt.Errorf("jose: unsupported key type %T", pub)
}

// ---------------------------------------------------------------------------
// JWS

// Sign produces a compact JWS. The "alg" header is set from the key; any
// value in header is overwritten.
func Sign(key crypto.Signer, header map[string]any, payload []byte) (string, error) {
	alg, err := algFor(key.Public())
	if err != nil {
		return "", err
	}
	h := map[string]any{}
	for k, v := range header {
		h[k] = v
	}
	h["alg"] = alg
	hj, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hj) + "." + b64.EncodeToString(payload)
	sig, err := rawSign(key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// SignJSON marshals claims and signs them.
func SignJSON(key crypto.Signer, header map[string]any, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return Sign(key, header, payload)
}

func rawSign(key crypto.Signer, input []byte) ([]byte, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, input), nil
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	case *mldsa.PrivateKey:
		return k.Sign(nil, input, nil)
	}
	return nil, fmt.Errorf("jose: unsupported signing key %T", key)
}

func rawVerify(pub crypto.PublicKey, input, sig []byte) error {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if ed25519.Verify(p, input, sig) {
			return nil
		}
	case *ecdsa.PublicKey:
		if len(sig) == 64 {
			sum := sha256.Sum256(input)
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			if ecdsa.Verify(p, sum[:], r, s) {
				return nil
			}
		}
	case *mldsa.PublicKey:
		if mldsa.Verify(p, input, sig, nil) == nil {
			return nil
		}
	}
	return ErrSignature
}

// JWS is a parsed, not yet verified, compact JWS.
type JWS struct {
	Header       map[string]any
	Payload      []byte
	signingInput []byte
	signature    []byte
}

// Parse splits and decodes a compact JWS without verifying it.
func Parse(token string) (*JWS, error) {
	if len(token) > 64<<10 {
		return nil, errors.New("jose: token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("jose: malformed compact JWS")
	}
	hj, err := b64.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("jose: malformed header")
	}
	var header map[string]any
	dec := json.NewDecoder(bytes.NewReader(hj))
	dec.UseNumber()
	if err := dec.Decode(&header); err != nil {
		return nil, errors.New("jose: malformed header")
	}
	payload, err := b64.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("jose: malformed payload")
	}
	sig, err := b64.Strict().DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("jose: malformed signature")
	}
	if crit, ok := header["crit"]; ok && crit != nil {
		return nil, errors.New("jose: critical header parameters are not supported")
	}
	return &JWS{Header: header, Payload: payload, signingInput: []byte(parts[0] + "." + parts[1]), signature: sig}, nil
}

// HeaderString returns a string header parameter.
func (j *JWS) HeaderString(name string) string {
	s, _ := j.Header[name].(string)
	return s
}

// Verify checks the signature with pub. The token's "alg" must be the one the
// key implies, so a token cannot choose a weaker or symmetric algorithm.
func (j *JWS) Verify(pub crypto.PublicKey) error {
	want, err := algFor(pub)
	if err != nil {
		return err
	}
	if j.HeaderString("alg") != want {
		return fmt.Errorf("jose: algorithm %q not accepted for this key (want %s)", j.HeaderString("alg"), want)
	}
	return rawVerify(pub, j.signingInput, j.signature)
}

// VerifyWithSet verifies with the key named by the token's kid.
func (j *JWS) VerifyWithSet(set JWKS) (JWK, error) {
	kid := j.HeaderString("kid")
	if kid == "" {
		return JWK{}, errors.New("jose: token has no kid")
	}
	k, ok := set.Find(kid)
	if !ok {
		return JWK{}, fmt.Errorf("jose: unknown kid %q", kid)
	}
	pub, err := k.PublicKey()
	if err != nil {
		return JWK{}, err
	}
	return k, j.Verify(pub)
}

// ---------------------------------------------------------------------------
// DPoP (RFC 9449)

// DPoPClaims are the claims of a DPoP proof.
type DPoPClaims struct {
	Jti   string `json:"jti"`
	Htm   string `json:"htm"`
	Htu   string `json:"htu"`
	Iat   int64  `json:"iat"`
	Ath   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// AccessTokenHash is the DPoP "ath" value of an access token.
func AccessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return b64.EncodeToString(sum[:])
}

// NormalizeHTU returns the URI a DPoP proof's htu is compared on: scheme and
// host lower-cased, default port removed, no query or fragment.
func NormalizeHTU(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("jose: htu %q is not an absolute URI", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

// NewDPoP creates a DPoP proof for one request. accessToken may be empty when
// the proof is sent to a token endpoint.
func NewDPoP(key crypto.Signer, method, uri, accessToken string, now time.Time) (string, error) {
	jwk, err := PublicJWK(key.Public())
	if err != nil {
		return "", err
	}
	if jwk.Kty == "AKP" {
		return "", errors.New("jose: ML-DSA DPoP proofs are not supported")
	}
	jwk.Kid, jwk.Alg = "", ""
	htu, err := NormalizeHTU(uri)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	c := DPoPClaims{Jti: b64.EncodeToString(jti), Htm: strings.ToUpper(method), Htu: htu, Iat: now.Unix()}
	if accessToken != "" {
		c.Ath = AccessTokenHash(accessToken)
	}
	return SignJSON(key, map[string]any{"typ": TypDPoP, "jwk": jwk}, c)
}

// DPoPResult is a verified DPoP proof.
type DPoPResult struct {
	Claims DPoPClaims
	JWK    JWK
	JKT    string // thumbprint of the proof key
	Key    crypto.PublicKey
}

// VerifyDPoP checks a DPoP proof against the request it came with.
// expectedJKT is the access token's cnf.jkt; empty means "no token bound yet".
// window bounds how far iat may be from now. Replay of the jti must be checked
// by the caller, which holds the cache.
func VerifyDPoP(proof, method, uri, accessToken, expectedJKT string, now time.Time, window time.Duration) (*DPoPResult, error) {
	if proof == "" {
		return nil, errors.New("DPoP proof required")
	}
	j, err := Parse(proof)
	if err != nil {
		return nil, fmt.Errorf("invalid DPoP proof: %w", err)
	}
	if j.HeaderString("typ") != TypDPoP {
		return nil, errors.New("invalid DPoP proof: typ must be dpop+jwt")
	}
	rawJWK, err := json.Marshal(j.Header["jwk"])
	if err != nil || j.Header["jwk"] == nil {
		return nil, errors.New("invalid DPoP proof: jwk header required")
	}
	var jwk JWK
	if err := json.Unmarshal(rawJWK, &jwk); err != nil {
		return nil, errors.New("invalid DPoP proof: malformed jwk")
	}
	if bytes.Contains(rawJWK, []byte(`"d"`)) {
		return nil, errors.New("invalid DPoP proof: jwk must not contain a private key")
	}
	// Proof keys stay classical for now: they live for one process.
	if jwk.Kty == "AKP" {
		return nil, errors.New("invalid DPoP proof: ML-DSA proof keys are not supported")
	}
	pub, err := jwk.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("invalid DPoP proof: %w", err)
	}
	if err := j.Verify(pub); err != nil {
		return nil, fmt.Errorf("invalid DPoP proof: %w", err)
	}
	jkt, err := jwk.Thumbprint()
	if err != nil {
		return nil, err
	}
	var c DPoPClaims
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		return nil, errors.New("invalid DPoP proof: malformed claims")
	}
	if len(c.Jti) < 16 || len(c.Jti) > 128 {
		return nil, errors.New("invalid DPoP proof: jti must be 16 to 128 characters")
	}
	if !strings.EqualFold(c.Htm, method) {
		return nil, fmt.Errorf("DPoP proof is for %s, request is %s", c.Htm, method)
	}
	want, err := NormalizeHTU(uri)
	if err != nil {
		return nil, err
	}
	got, err := NormalizeHTU(c.Htu)
	if err != nil || got != want {
		return nil, fmt.Errorf("DPoP proof is for %s, request is %s", c.Htu, want)
	}
	iat := time.Unix(c.Iat, 0)
	if iat.Before(now.Add(-window)) || iat.After(now.Add(5*time.Second)) {
		return nil, errors.New("DPoP proof is stale or from the future")
	}
	if accessToken != "" && c.Ath != AccessTokenHash(accessToken) {
		return nil, errors.New("DPoP proof is not bound to this access token (ath)")
	}
	if expectedJKT != "" && jkt != expectedJKT {
		return nil, errors.New("DPoP proof key does not match the token's cnf.jkt")
	}
	return &DPoPResult{Claims: c, JWK: jwk, JKT: jkt, Key: pub}, nil
}

// ---------------------------------------------------------------------------
// HTTP Message Signatures (RFC 9421) and Content-Digest (RFC 9530)

// ContentDigest returns the Content-Digest header value for body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// CheckContentDigest verifies a Content-Digest header against body. Only
// sha-256 is accepted.
func CheckContentDigest(header string, body []byte) error {
	if header == "" {
		return errors.New("Content-Digest header required")
	}
	for _, member := range strings.Split(header, ",") {
		member = strings.TrimSpace(member)
		if strings.HasPrefix(member, "sha-256=") {
			if member == ContentDigest(body) {
				return nil
			}
			return errors.New("Content-Digest does not match the request body")
		}
	}
	return errors.New("Content-Digest must include sha-256")
}

// SigAlg returns the RFC 9421 algorithm name for a public key.
func SigAlg(pub crypto.PublicKey) (string, error) {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		return "ed25519", nil
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P256() {
			return "ecdsa-p256-sha256", nil
		}
	}
	return "", fmt.Errorf("jose: unsupported key type %T", pub)
}

// SignatureBase builds the RFC 9421 signature base. components are derived
// components ("@method", "@target-uri") or lower-case header names.
func SignatureBase(method, targetURI string, h http.Header, components []string, params string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		var v string
		switch c {
		case "@method":
			v = strings.ToUpper(method)
		case "@target-uri":
			v = targetURI
		default:
			if strings.HasPrefix(c, "@") || c != strings.ToLower(c) {
				return "", fmt.Errorf("unsupported signature component %q", c)
			}
			vals := h.Values(c)
			if len(vals) == 0 {
				return "", fmt.Errorf("signed header %q is missing", c)
			}
			for i := range vals {
				vals[i] = strings.TrimSpace(vals[i])
			}
			v = strings.Join(vals, ", ")
		}
		b.WriteString(`"` + c + `": ` + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + params)
	return b.String(), nil
}

func signatureParams(components []string, created int64, keyid, alg string) string {
	quoted := make([]string, len(components))
	for i, c := range components {
		quoted[i] = `"` + c + `"`
	}
	return "(" + strings.Join(quoted, " ") + ");created=" + strconv.FormatInt(created, 10) +
		`;keyid="` + keyid + `";alg="` + alg + `"`
}

// SignRequest signs the given components of a request. It returns the
// Signature-Input and Signature header values, using the label "sig1".
func SignRequest(key crypto.Signer, keyid, method, targetURI string, h http.Header, components []string, now time.Time) (string, string, error) {
	alg, err := SigAlg(key.Public())
	if err != nil {
		return "", "", err
	}
	params := signatureParams(components, now.Unix(), keyid, alg)
	base, err := SignatureBase(method, targetURI, h, components, params)
	if err != nil {
		return "", "", err
	}
	sig, err := rawSign(key, []byte(base))
	if err != nil {
		return "", "", err
	}
	return "sig1=" + params, "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":", nil
}

// SignedRequest describes a verified message signature.
type SignedRequest struct {
	Components []string
	Created    time.Time
	KeyID      string
}

// VerifyRequest verifies the first signature of a request with pub. Every
// name in required must be among the covered components.
func VerifyRequest(pub crypto.PublicKey, method, targetURI string, h http.Header, required []string, now time.Time, window time.Duration) (*SignedRequest, error) {
	input, sigHeader := h.Get("Signature-Input"), h.Get("Signature")
	if input == "" || sigHeader == "" {
		return nil, errors.New("HTTP message signature required (Signature-Input and Signature)")
	}
	label, params, ok := strings.Cut(input, "=")
	if !ok || strings.Contains(params, ", sig") {
		return nil, errors.New("Signature-Input must carry exactly one signature")
	}
	if !strings.HasPrefix(params, "(") {
		return nil, errors.New("malformed Signature-Input")
	}
	end := strings.Index(params, ")")
	if end < 0 {
		return nil, errors.New("malformed Signature-Input")
	}
	var components []string
	for _, f := range strings.Fields(params[1:end]) {
		if len(f) < 2 || f[0] != '"' || f[len(f)-1] != '"' {
			return nil, errors.New("malformed Signature-Input component")
		}
		components = append(components, f[1:len(f)-1])
	}
	values := map[string]string{}
	for _, p := range strings.Split(params[end+1:], ";") {
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return nil, errors.New("malformed Signature-Input parameter")
		}
		values[k] = strings.Trim(v, `"`)
	}
	wantAlg, err := SigAlg(pub)
	if err != nil {
		return nil, err
	}
	if a := values["alg"]; a != "" && a != wantAlg {
		return nil, fmt.Errorf("signature algorithm %q not accepted for this key", a)
	}
	created, err := strconv.ParseInt(values["created"], 10, 64)
	if err != nil {
		return nil, errors.New("signature must carry created")
	}
	ct := time.Unix(created, 0)
	if ct.Before(now.Add(-window)) || ct.After(now.Add(5*time.Second)) {
		return nil, errors.New("message signature is stale or from the future")
	}
	have := map[string]bool{}
	for _, c := range components {
		have[c] = true
	}
	var missing []string
	for _, r := range required {
		if !have[r] {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("message signature must cover %s", strings.Join(missing, ", "))
	}
	sigLabel, sigValue, ok := strings.Cut(sigHeader, "=")
	if !ok || sigLabel != label || len(sigValue) < 2 || sigValue[0] != ':' || sigValue[len(sigValue)-1] != ':' {
		return nil, errors.New("malformed Signature header")
	}
	sig, err := base64.StdEncoding.DecodeString(sigValue[1 : len(sigValue)-1])
	if err != nil {
		return nil, errors.New("malformed Signature header")
	}
	base, err := SignatureBase(method, targetURI, h, components, params)
	if err != nil {
		return nil, err
	}
	if err := rawVerify(pub, []byte(base), sig); err != nil {
		return nil, errors.New("HTTP message signature does not verify")
	}
	return &SignedRequest{Components: components, Created: ct, KeyID: values["keyid"]}, nil
}
