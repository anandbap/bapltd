// Package svid issues and verifies JWT-SVIDs: short-lived signed tokens that say "the holder is this
// SPIFFE ID" and are good for one named audience.
//
// The SPIFFE JWT-SVID standard allows only RSA and ECDSA signatures, so ES256 is what a standard SPIFFE
// library accepts. This package also signs with Ed25519 and with ML-DSA-65, the algorithms the rest of
// the control plane already uses, for verifiers that are ours. The caller chooses; there is no fallback
// from one algorithm to another.
//
// The SVID keys are their own keys. They are derived under labels no other key uses and published in
// their own key set (marked use "jwt-svid"), so a grant key can never verify an SVID and an SVID key can
// never verify a grant.
package svid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"bap-controlplane/internal/spiffeid"
	"bap-controlplane/pkg/jose"
)

const (
	// KeyUse marks a key in the published key set as an SVID verification key.
	KeyUse = "jwt-svid"
	// TTL is how long an issued SVID is good for.
	TTL = 5 * time.Minute
	// MaxLifetime is the longest lifetime a verifier accepts, whatever the issuer says.
	MaxLifetime = time.Hour

	maxAudiences    = 8
	maxAudienceLen  = 256
	allowedClockLag = 30 * time.Second
)

// Issuer signs SVIDs. It is safe for concurrent use: it holds keys and nothing else.
type Issuer struct {
	keys map[string]signingKey
	set  jose.JWKS
}

type signingKey struct {
	signer crypto.Signer
	jwk    jose.JWK
}

// Claims are the claims of a JWT-SVID.
type Claims struct {
	Sub string   `json:"sub"`
	Aud []string `json:"aud"`
	Exp int64    `json:"exp"`
	Iat int64    `json:"iat"`
	Jti string   `json:"jti,omitempty"`
}

func seed(secret, label string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// NewIssuer derives the SVID keys from the control plane's stable secret, so a deployment needs no new
// key file. A key this build cannot make (ML-DSA-65 in a FIPS-only build) is left out and asking for its
// algorithm is an error.
func NewIssuer(secret string) (*Issuer, error) {
	if secret == "" {
		return nil, errors.New("svid: no secret to derive keys from")
	}
	iss := &Issuer{keys: map[string]signingKey{}}
	add := func(alg string, signer crypto.Signer) error {
		jwk, err := jose.PublicJWK(signer.Public())
		if err != nil {
			return err
		}
		jwk.Use = KeyUse
		iss.keys[alg] = signingKey{signer: signer, jwk: jwk}
		iss.set.Keys = append(iss.set.Keys, jwk)
		return nil
	}

	es, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed(secret, "bap.svid.es256.v1"))
	if err != nil {
		return nil, fmt.Errorf("svid: ES256 key: %w", err)
	}
	if err := add(jose.AlgES256, es); err != nil {
		return nil, err
	}
	if err := add(jose.AlgEdDSA, ed25519.NewKeyFromSeed(seed(secret, "bap.svid.eddsa.v1"))); err != nil {
		return nil, err
	}
	if pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed(secret, "bap.svid.mldsa65.v1")); err == nil {
		if err := add(jose.AlgMLDSA65, pq); err != nil {
			return nil, err
		}
	}
	return iss, nil
}

// Algorithms lists what this issuer can sign with.
func (i *Issuer) Algorithms() []string {
	var out []string
	for _, a := range []string{jose.AlgES256, jose.AlgEdDSA, jose.AlgMLDSA65} {
		if _, ok := i.keys[a]; ok {
			out = append(out, a)
		}
	}
	return out
}

// Bundle is the key set that verifies this issuer's SVIDs.
func (i *Issuer) Bundle() jose.JWKS {
	return jose.JWKS{Keys: append([]jose.JWK(nil), i.set.Keys...)}
}

// AddPreviousSecret publishes verification-only public keys derived from a prior control-plane
// secret alongside the active keys, enabling zero-downtime key rotation across verifiers.
func (i *Issuer) AddPreviousSecret(prev string) error {
	if prev == "" {
		return nil
	}
	old, err := NewIssuer(prev)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, k := range i.set.Keys {
		have[k.Kid] = true
	}
	for _, k := range old.set.Keys {
		if !have[k.Kid] {
			i.set.Keys = append(i.set.Keys, k)
			have[k.Kid] = true
		}
	}
	return nil
}

// Issue signs an SVID for subject, good for the given audiences. An empty alg means ES256.
func (i *Issuer) Issue(subject string, audience []string, alg string, now time.Time) (string, Claims, error) {
	if alg == "" {
		alg = jose.AlgES256
	}
	key, ok := i.keys[alg]
	if !ok {
		return "", Claims{}, fmt.Errorf("svid: algorithm %q is not available (use one of %s)", alg, strings.Join(i.Algorithms(), ", "))
	}
	if _, err := spiffeid.Parse(subject); err != nil {
		return "", Claims{}, fmt.Errorf("svid: subject is not a SPIFFE ID: %w", err)
	}
	if err := checkAudience(audience); err != nil {
		return "", Claims{}, err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", Claims{}, err
	}
	c := Claims{
		Sub: subject,
		Aud: append([]string(nil), audience...),
		Iat: now.Unix(),
		Exp: now.Add(TTL).Unix(),
		Jti: hex.EncodeToString(jti),
	}
	token, err := jose.SignJSON(key.signer, map[string]any{"typ": "JWT", "kid": key.jwk.Kid}, c)
	if err != nil {
		return "", Claims{}, err
	}
	return token, c, nil
}

func checkAudience(aud []string) error {
	if len(aud) == 0 {
		return errors.New("svid: an audience is required")
	}
	if len(aud) > maxAudiences {
		return fmt.Errorf("svid: at most %d audiences", maxAudiences)
	}
	for _, a := range aud {
		if a == "" || len(a) > maxAudienceLen {
			return errors.New("svid: an audience must be 1 to 256 characters")
		}
	}
	return nil
}

// Verify checks token against bundle for the given audience and trust domain, and returns its claims.
// It refuses a token that is expired, not yet valid, lives longer than MaxLifetime, is signed by a key
// that is not an SVID key, names another audience, or whose subject is not a SPIFFE ID of the trust
// domain. Use it with the bundle you fetched from the issuer, never with a grant key set.
func Verify(token string, bundle jose.JWKS, audience, trustDomain string, now time.Time) (*Claims, error) {
	return verifySVID(token, bundle, audience, trustDomain, now, false)
}

// VerifyFederated checks a JWT-SVID issued by an external federated SPIFFE authority (such as
// SPIRE) whose workload paths (e.g. /ns/prod/sa/worker) do not use BAP's internal path shapes.
func VerifyFederated(token string, bundle jose.JWKS, audience, trustDomain string, now time.Time) (*Claims, error) {
	return verifySVID(token, bundle, audience, trustDomain, now, true)
}

func verifySVID(token string, bundle jose.JWKS, audience, trustDomain string, now time.Time, allowExternalPath bool) (*Claims, error) {
	if audience == "" || trustDomain == "" {
		return nil, errors.New("svid: audience and trust domain are required")
	}
	jws, err := jose.Parse(token)
	if err != nil {
		return nil, err
	}
	if typ := jws.HeaderString("typ"); typ != "" && typ != "JWT" && typ != "JWS" {
		return nil, fmt.Errorf("svid: unexpected token type %q", typ)
	}
	key, err := jws.VerifyWithSet(bundle)
	if err != nil {
		return nil, err
	}
	if key.Use != KeyUse {
		return nil, errors.New("svid: the signing key is not an SVID key")
	}

	var raw struct {
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Exp int64           `json:"exp"`
		Iat int64           `json:"iat"`
		Nbf int64           `json:"nbf"`
		Jti string          `json:"jti"`
	}
	if err := json.Unmarshal(jws.Payload, &raw); err != nil {
		return nil, errors.New("svid: malformed claims")
	}
	var aud []string
	if err := json.Unmarshal(raw.Aud, &aud); err != nil {
		var one string
		if json.Unmarshal(raw.Aud, &one) != nil {
			return nil, errors.New("svid: malformed audience")
		}
		aud = []string{one}
	}

	if raw.Exp == 0 {
		return nil, errors.New("svid: no expiry")
	}
	exp := time.Unix(raw.Exp, 0)
	if !now.Before(exp) {
		return nil, errors.New("svid: expired")
	}
	if raw.Nbf != 0 && time.Unix(raw.Nbf, 0).After(now.Add(allowedClockLag)) {
		return nil, errors.New("svid: not yet valid")
	}
	if raw.Iat != 0 {
		iat := time.Unix(raw.Iat, 0)
		if iat.After(now.Add(allowedClockLag)) {
			return nil, errors.New("svid: issued in the future")
		}
		if exp.Sub(iat) > MaxLifetime {
			return nil, errors.New("svid: lifetime is longer than allowed")
		}
	} else if exp.After(now.Add(MaxLifetime)) {
		return nil, errors.New("svid: expires too far ahead")
	}
	found := false
	for _, a := range aud {
		if a == audience {
			found = true
		}
	}
	if !found {
		return nil, errors.New("svid: not issued for this audience")
	}
	if allowExternalPath {
		if !strings.HasPrefix(raw.Sub, "spiffe://"+trustDomain+"/") || len(raw.Sub) <= len("spiffe://"+trustDomain+"/") {
			return nil, errors.New("svid: subject is not a valid SPIFFE ID for this trust domain")
		}
		if strings.ContainsAny(raw.Sub, "?# \t\r\n") {
			return nil, errors.New("svid: subject contains invalid SPIFFE ID characters")
		}
	} else {
		id, err := spiffeid.Parse(raw.Sub)
		if err != nil {
			return nil, errors.New("svid: subject is not a SPIFFE ID")
		}
		if id.TrustDomain != trustDomain {
			return nil, errors.New("svid: subject is in another trust domain")
		}
	}
	return &Claims{Sub: raw.Sub, Aud: aud, Exp: raw.Exp, Iat: raw.Iat, Jti: raw.Jti}, nil
}
