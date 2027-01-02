package authz

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/pkg/jose"
)

// An identity token says which instance a program is. It carries no action, resource or scope: a
// gateway that is shown one asks the control plane what that instance may do.

const (
	identityTTL = 5 * time.Minute
	identityUse = "identity"
)

// MintIdentity signs a token for one audience, bound to the instance's key.
func (tm *TokenMinter) MintIdentity(inst *instances.Instance, audience, sessionID string, now time.Time) (string, time.Time, error) {
	if inst == nil || inst.JKT == "" || audience == "" {
		return "", time.Time{}, errors.New("an identity token needs an instance with a key and an audience")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	expires := now.Add(identityTTL).Truncate(time.Second)
	key, kid := tm.grantSigner()
	token, err := jose.SignJSON(key, map[string]any{"typ": jose.TypIdentity, "kid": kid}, &jose.GrantToken{
		Iss: tm.Issuer(), Sub: inst.ID, Aud: audience, Sid: sessionID,
		Iat: now.Unix(), Nbf: now.Unix(), Exp: expires.Unix(), Jti: base64.RawURLEncoding.EncodeToString(raw[:]),
		Cnf: &jose.Confirmation{JKT: inst.JKT},
		BAP: &jose.BAPContext{TokenUse: identityUse, Instance: inst.ID, ParentInstance: inst.Parent,
			Assurance: inst.Assurance, IdentityTier: inst.Tier},
	})
	return token, expires, err
}

// VerifyIdentity checks an identity token this control plane signed and that has not expired. Whether
// the instance may still run is the caller's question.
func (tm *TokenMinter) VerifyIdentity(token string) (*jose.GrantToken, error) {
	j, err := jose.Parse(token)
	if err != nil {
		return nil, errors.New("malformed identity token")
	}
	if j.HeaderString("typ") != jose.TypIdentity {
		return nil, errors.New("not an identity token")
	}
	signer, err := tm.verifySignature(j, token)
	if err != nil {
		return nil, errors.New("invalid identity token signature")
	}
	// Only the key that signs grants signs identities.
	if signer.Kid == tm.workstationJWK.Kid || (tm.signGrantsPQ && signer.Kid == tm.publicJWK.Kid) {
		return nil, errors.New("invalid identity token signature")
	}
	var w jose.GrantToken
	if err := json.Unmarshal(j.Payload, &w); err != nil {
		return nil, errors.New("malformed identity token")
	}
	now := time.Now().Unix()
	switch {
	case w.Iss != tm.Issuer():
		return nil, errors.New("the identity token is from another issuer")
	case w.Exp <= now || w.Nbf > now:
		return nil, errors.New("the identity token has expired")
	case w.BAP == nil || w.BAP.TokenUse != identityUse || w.BAP.Instance == "" || w.Cnf == nil || w.Cnf.JKT == "":
		return nil, errors.New("the identity token is incomplete")
	}
	return &w, nil
}
