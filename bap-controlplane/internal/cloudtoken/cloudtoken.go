// Package cloudtoken signs the tokens a cloud account trusts BAP for (ADR-018). Its key signs nothing else.
package cloudtoken

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"bap-controlplane/pkg/jose"
)

const (
	Audience = "sts.amazonaws.com"
	TTL      = 5 * time.Minute
)

type Issuer struct {
	url string
	key *ecdsa.PrivateKey
	jwk jose.JWK
}

// New refuses an issuer URL that AWS would not accept.
func New(seed []byte, issuerURL string) (*Issuer, error) {
	u, err := url.Parse(issuerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !strings.HasSuffix(u.Path, "/cloud") {
		return nil, errors.New("cloudtoken: the issuer must be https://<host>/.../cloud, with no port or query")
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed)
	if err != nil {
		return nil, fmt.Errorf("cloudtoken: key: %w", err)
	}
	jwk, err := jose.PublicJWK(key.Public())
	if err != nil {
		return nil, fmt.Errorf("cloudtoken: key: %w", err)
	}
	jwk.Use, jwk.Alg = "sig", jose.AlgES256
	return &Issuer{url: issuerURL, key: key, jwk: jwk}, nil
}

func (i *Issuer) JWKS() jose.JWKS { return jose.JWKS{Keys: []jose.JWK{i.jwk}} }

func (i *Issuer) Discovery() map[string]any {
	return map[string]any{
		"issuer":                                i.url,
		"jwks_uri":                              i.url + "/jwks",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{jose.AlgES256},
	}
}

// Issue signs a token for subject and returns it with its expiry.
func (i *Issuer) Issue(subject string, now time.Time) (string, time.Time, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", time.Time{}, err
	}
	exp := time.Unix(now.Add(TTL).Unix(), 0).UTC()
	token, err := jose.SignJSON(i.key, map[string]any{"typ": "JWT", "kid": i.jwk.Kid}, map[string]any{
		"iss": i.url, "sub": subject, "aud": Audience,
		"iat": now.Unix(), "exp": exp.Unix(), "jti": hex.EncodeToString(jti),
	})
	return token, exp, err
}
