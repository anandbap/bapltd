package authz

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// DefaultGrantAudience is the audience of a grant whose request names none.
// A deployment sets BAP_GRANT_AUDIENCE (control plane) and
// BAP_GATEWAY_AUDIENCE (gateway) to the gateway's URL instead.
const DefaultGrantAudience = "urn:bap:gateway"

// issuerSeed derives the grant issuer's Ed25519 seed from the control plane's
// stable secret, so production needs no new key file. The label separates it
// from every other use of the secret.
func issuerSeed(secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("bap.grant-issuer.v1"))
	return mac.Sum(nil)
}

// workstationIssuer derives the ML-DSA-65 key that signs workstation
// credentials, under its own label.
func workstationIssuer(secret string) (*mldsa.PrivateKey, jose.JWK, error) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("bap.workstation-issuer.mldsa65.v1"))
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mac.Sum(nil))
	if err != nil {
		return nil, jose.JWK{}, err
	}
	jwk, err := jose.PublicJWK(key.Public())
	if err != nil {
		return nil, jose.JWK{}, err
	}
	return key, jwk, nil
}

// grantIssuerPQ derives the ML-DSA-65 key that signs grants and their status
// list. It is separate from the workstation key: that one is never published
// and signs nothing but workstation credentials.
func grantIssuerPQ(secret string) (*mldsa.PrivateKey, jose.JWK, error) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("bap.grant-issuer.mldsa65.v1"))
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mac.Sum(nil))
	if err != nil {
		return nil, jose.JWK{}, err
	}
	jwk, err := jose.PublicJWK(key.Public())
	if err != nil {
		return nil, jose.JWK{}, err
	}
	return key, jwk, nil
}

// SetGrantSignature chooses the algorithm of new grants and of the status list:
// "EdDSA" (also the empty string) or "ML-DSA-65". It never falls back. The
// ML-DSA key is published in the JWKS only while it is chosen, so every
// verifier must understand AKP keys before this is turned on. Call it before
// serving requests; grants do not outlive a restart, so there is nothing
// signed the other way to keep verifying.
func (tm *TokenMinter) SetGrantSignature(alg string) error {
	switch alg {
	case "", jose.AlgEdDSA:
		tm.signGrantsPQ = false
	case jose.AlgMLDSA65:
		if tm.grantKeyPQ == nil {
			return errors.New("ML-DSA-65 grant signatures are unavailable in this build")
		}
		tm.signGrantsPQ = true
	default:
		return fmt.Errorf("unknown grant signature %q: use %s or %s", alg, jose.AlgEdDSA, jose.AlgMLDSA65)
	}
	return nil
}

// GrantSignature returns the algorithm of new grants.
func (tm *TokenMinter) GrantSignature() string {
	if tm.signGrantsPQ {
		return jose.AlgMLDSA65
	}
	return jose.AlgEdDSA
}

// grantSigner returns the key that signs grants and the status list, and its kid.
func (tm *TokenMinter) grantSigner() (crypto.Signer, string) {
	if tm.signGrantsPQ {
		return tm.grantKeyPQ, tm.grantJWKPQ.Kid
	}
	return tm.issuerKey, tm.publicJWK.Kid
}

// SetWorkstationSignature chooses the algorithm of new workstation credentials:
// "EdDSA" (also the empty string) or "ML-DSA-65". It never falls back: a value
// that cannot be honoured is an error. Credentials of either algorithm keep
// verifying whatever is chosen. Call it before serving requests.
func (tm *TokenMinter) SetWorkstationSignature(alg string) error {
	switch alg {
	case "", jose.AlgEdDSA:
		tm.signWorkstationPQ = false
	case jose.AlgMLDSA65:
		if tm.workstationKey == nil {
			return errors.New("ML-DSA-65 workstation signatures are unavailable in this build")
		}
		tm.signWorkstationPQ = true
	default:
		return fmt.Errorf("unknown workstation signature %q: use %s or %s", alg, jose.AlgEdDSA, jose.AlgMLDSA65)
	}
	return nil
}

// WorkstationSignature returns the algorithm of new workstation credentials.
func (tm *TokenMinter) WorkstationSignature() string {
	if tm.signWorkstationPQ {
		return jose.AlgMLDSA65
	}
	return jose.AlgEdDSA
}

// verificationKeys are the keys this control plane accepts. It is the published
// JWKS plus the workstation key, which only the control plane verifies and so
// is not published.
func (tm *TokenMinter) verificationKeys() jose.JWKS {
	set := tm.JWKS()
	if tm.signGrantsPQ {
		// Still needed here for Ed25519 workstation credentials.
		set.Keys = append(set.Keys, tm.publicJWK)
	}
	if tm.workstationKey != nil {
		set.Keys = append(set.Keys, tm.workstationJWK)
	}
	return set
}

// SetIssuer sets the issuer identifier (RFC 8414): the control plane's public
// base URL. It is the "iss" of every token and the base of status list URIs.
func (tm *TokenMinter) SetIssuer(issuer string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.issuer = strings.TrimRight(issuer, "/")
}

// Issuer returns the issuer identifier.
func (tm *TokenMinter) Issuer() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.issuer
}

// SetDefaultAudience sets the audience of grants whose request names none.
func (tm *TokenMinter) SetDefaultAudience(aud string) {
	if aud == "" {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.defaultAudience = aud
}

// DefaultAudience returns the default grant audience.
func (tm *TokenMinter) DefaultAudience() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.defaultAudience
}

// AddPreviousSecret publishes verification-only public keys derived from a prior control-plane
// secret in both /.well-known/jwks.json and /.well-known/spiffe-bundle.json during key rotation.
func (tm *TokenMinter) AddPreviousSecret(prev string) {
	tm.addPreviousGrantKey(prev)
	tm.addPreviousSVIDKey(prev)
}

func (tm *TokenMinter) addPreviousSVIDKey(prev string) {
	if prev = strings.TrimSpace(prev); prev == "" {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.svid != nil {
		_ = tm.svid.AddPreviousSecret(prev)
	}
}

func (tm *TokenMinter) addPreviousGrantKey(prev string) {
	prev = strings.TrimSpace(prev)
	if prev == "" {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.signGrantsPQ {
		if _, jwk, err := grantIssuerPQ(prev); err == nil && jwk.Kid != tm.grantJWKPQ.Kid {
			jwk.Use = "sig"
			tm.prevGrantJWKs = append(tm.prevGrantJWKs, jwk)
		}
	} else {
		oldKey := ed25519.NewKeyFromSeed(issuerSeed(prev))
		if jwk, err := jose.PublicJWK(oldKey.Public()); err == nil && jwk.Kid != tm.publicJWK.Kid {
			jwk.Use = "sig"
			tm.prevGrantJWKs = append(tm.prevGrantJWKs, jwk)
		}
	}
}

// JWKS returns the public keys that verify this issuer's tokens. With ML-DSA
// grants on, the Ed25519 key is left out: nothing a resource server verifies
// is signed with it, so a forged Ed25519 grant must not verify anywhere.
func (tm *TokenMinter) JWKS() jose.JWKS {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	k := tm.publicJWK
	if tm.signGrantsPQ {
		k = tm.grantJWKPQ
	}
	k.Use = "sig"
	keys := make([]jose.JWK, 0, 1+len(tm.prevGrantJWKs))
	keys = append(keys, k)
	keys = append(keys, tm.prevGrantJWKs...)
	return jose.JWKS{Keys: keys}
}

// KeyID returns the kid of the key that signs grants.
func (tm *TokenMinter) KeyID() string {
	_, kid := tm.grantSigner()
	return kid
}

// AuthorityEpoch identifies this control-plane run. Grants of an earlier run
// are refused, because their use counts were not kept.
func (tm *TokenMinter) AuthorityEpoch() string { return tm.authorityEpoch }

// StatusListURI is where this run's Token Status List is published.
func (tm *TokenMinter) StatusListURI() string {
	return tm.Issuer() + "/oauth2/status/" + tm.authorityEpoch
}

// sign serializes and signs claims as an RFC 9068 access token. Grants are
// signed with the grant algorithm; workstation credentials with their own.
func (tm *TokenMinter) sign(c *GrantClaims) (string, error) {
	// Check final claims, including inherited limits, before reserving a status entry.
	if c.Constraints != nil && c.Constraints.MaxAmount > 0 {
		return "", errors.New("amount limits are not supported yet (max_amount)")
	}
	if c.TokenUse != "workstation" {
		tm.mu.Lock()
		tm.assignStatusLocked(c)
		tm.mu.Unlock()
	}
	key, kid := tm.grantSigner()
	if c.TokenUse == "workstation" {
		key, kid = tm.issuerKey, tm.publicJWK.Kid
		if tm.signWorkstationPQ {
			key, kid = tm.workstationKey, tm.workstationJWK.Kid
		}
	}
	return jose.SignJSON(key, map[string]any{"typ": jose.TypAccessToken, "kid": kid}, c.wire())
}

// assignStatusLocked gives a newly minted grant its status list entry. The
// caller holds tm.mu.
func (tm *TokenMinter) assignStatusLocked(c *GrantClaims) {
	index := tm.nextStatusIdx
	if tm.shared != nil && tm.shared.nextIndex != nil {
		index = tm.shared.nextIndex(index)
	}
	c.StatusIdx = index
	c.StatusURI = tm.issuer + "/oauth2/status/" + tm.authorityEpoch
	tm.statusIdx[c.GrantID] = index
	if c.Instance != "" {
		tm.grantInstance[c.GrantID] = c.Instance
	}
	tm.touchLocked(c.GrantID)
	if c.Exp > 0 {
		tm.grantExpiry[c.GrantID] = c.Exp
	}
	tm.nextStatusIdx = index + 1
}

// parse verifies the signature and issuer of a token and decodes its claims.
// Expiry, epoch and revocation are checked by Verify.
func (tm *TokenMinter) parse(token string) (*GrantClaims, error) {
	j, err := jose.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("malformed token structure")
	}
	if j.HeaderString("alg") == "HS256" {
		return tm.parseLegacyWorkstation(token)
	}
	if typ := j.HeaderString("typ"); typ != jose.TypAccessToken {
		return nil, fmt.Errorf("token type %q is not an access token", typ)
	}
	signer, err := tm.verifySignature(j, token)
	if err != nil {
		return nil, fmt.Errorf("invalid token signature (tampering detected)")
	}
	var w jose.GrantToken
	if err := json.Unmarshal(j.Payload, &w); err != nil {
		return nil, fmt.Errorf("failed to parse claims JSON: %w", err)
	}
	if signer.Kid == tm.workstationJWK.Kid && (w.BAP == nil || w.BAP.TokenUse != "workstation") {
		return nil, fmt.Errorf("the workstation issuer key signs only workstation credentials")
	}
	workstation := w.BAP != nil && w.BAP.TokenUse == "workstation"
	if tm.signGrantsPQ {
		if signer.Kid == tm.grantJWKPQ.Kid && workstation {
			return nil, fmt.Errorf("the grant issuer key does not sign workstation credentials")
		}
		if signer.Kid == tm.publicJWK.Kid && !workstation {
			return nil, fmt.Errorf("grants are signed with ML-DSA-65; an Ed25519 grant is refused")
		}
	}
	if w.Iss != tm.Issuer() {
		return nil, fmt.Errorf("token issuer %q is not this control plane", w.Iss)
	}
	return fromWire(&w), nil
}

// verifySignature checks the token's signature once. A key no longer accepted is checked afresh, and
// so refused.
func (tm *TokenMinter) verifySignature(j *jose.JWS, token string) (jose.JWK, error) {
	keys := tm.verificationKeys()
	if kid, ok := tm.verified.kid(token); ok {
		if signer, ok := keys.Find(kid); ok {
			return signer, nil
		}
	}
	signer, err := j.VerifyWithSet(keys)
	if err == nil {
		tm.verified.remember(token, signer.Kid)
	}
	return signer, err
}

// parseLegacyWorkstation accepts workstation enrollment credentials minted
// before grants moved to EdDSA (December 2026), so enrolled machines need not
// log in again. They stay verifiable only here, at the control plane, and
// only as workstation identity: a legacy execution grant is refused.
func (tm *TokenMinter) parseLegacyWorkstation(token string) (*GrantClaims, error) {
	if tm.noLegacy {
		return nil, fmt.Errorf("credentials from before EdDSA are not accepted with separate keys; enroll again")
	}
	parts := strings.Split(token, ".")
	mac := hmac.New(sha256.New, tm.legacySecret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal([]byte(parts[2]), []byte(base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))) {
		return nil, fmt.Errorf("invalid token signature (tampering detected)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode claims: %w", err)
	}
	var legacy struct {
		TokenUse    string   `json:"token_use"`
		AgentID     string   `json:"agent_id"`
		GrantID     string   `json:"jti"`
		Sub         string   `json:"sub"`
		AppID       string   `json:"app_id"`
		InstanceID  string   `json:"instance_id"`
		SPIFFEID    string   `json:"spiffe_id"`
		AgentName   string   `json:"agent_name"`
		SessionID   string   `json:"session_id"`
		Action      string   `json:"action"`
		Resource    string   `json:"resource"`
		Scopes      []string `json:"scopes"`
		UserEmail   string   `json:"user_email"`
		Department  string   `json:"department"`
		Groups      []string `json:"groups"`
		AuthMode    string   `json:"auth_mode"`
		IdPProvider string   `json:"idp_provider"`
		Iss         string   `json:"iss"`
		Iat         int64    `json:"iat"`
		Exp         int64    `json:"exp"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, fmt.Errorf("failed to parse claims JSON: %w", err)
	}
	c := &GrantClaims{
		TokenUse: legacy.TokenUse, AgentID: legacy.AgentID, GrantID: legacy.GrantID, Sub: legacy.Sub,
		AppID: legacy.AppID, InstanceID: legacy.InstanceID, SPIFFEID: legacy.SPIFFEID, AgentName: legacy.AgentName,
		SessionID: legacy.SessionID, Action: legacy.Action, Resource: legacy.Resource, Scopes: legacy.Scopes,
		UserEmail: legacy.UserEmail, Department: legacy.Department, Groups: legacy.Groups,
		AuthMode: legacy.AuthMode, IdPProvider: legacy.IdPProvider,
		Iss: tm.Issuer(), Aud: tm.Issuer(), Iat: legacy.Iat, Exp: legacy.Exp, Legacy: true,
	}
	if legacy.Iss != "bap-controlplane" || !IsWorkstationCredential(c) {
		return nil, fmt.Errorf("legacy HS256 tokens are accepted only as workstation enrollment; acquire a new grant")
	}
	return c, nil
}

// wire converts claims to the standard token claim set.
func (c *GrantClaims) wire() *jose.GrantToken {
	w := &jose.GrantToken{
		Iss: c.Iss, Aud: c.Aud, Iat: c.Iat, Nbf: c.Iat, Exp: c.Exp, Jti: c.GrantID,
		ClientID: c.AgentID, Scope: strings.Join(c.Scopes, " "), Sid: c.SessionID,
	}
	if w.ClientID == "" {
		w.ClientID = c.Sub
	}
	ctx := &jose.BAPContext{
		TokenUse: c.TokenUse, AuthorityEpoch: c.AuthorityEpoch, AgentID: c.AgentID, AppID: c.AppID,
		InstanceID: c.InstanceID, SPIFFEID: c.SPIFFEID, AgentName: c.AgentName, EnvProfile: c.EnvProfile,
		BinaryHash: c.BinaryHash, Department: c.Department, Groups: c.Groups, TaskID: c.TaskID,
		AuthMode: c.AuthMode, IdPProvider: c.IdPProvider,
		ParentGrantID: c.ParentGrantID, ParentSessionID: c.ParentSessionID, RootGrantID: c.RootGrantID,
		RootAgentID: c.RootAgentID, ParentAgentID: c.ParentAgentID, Lineage: c.Lineage,
		LineageTree: c.LineageTree, Depth: c.Depth,
		Instance: c.Instance, ParentInstance: c.ParentInstance, Assurance: c.Assurance, IdentityTier: c.IdentityTier,
	}
	if raw, err := json.Marshal(c.Containment); err == nil {
		ctx.Containment = raw
	}
	// RFC 8693: an execution grant is issued to an agent acting for a person.
	// The person is the subject and the agent the actor; the delegation chain
	// nests below it. Workstation enrollment is the agent's own identity.
	// An instance grant names the instance as the agent; the workstation it runs on is its host.
	agent := c.Workload()
	if agent != c.Sub {
		ctx.Host = c.Sub
	}
	if c.TokenUse != "workstation" && c.UserEmail != "" {
		w.Sub = c.UserEmail
		w.Act = &jose.Actor{Sub: agent}
		tail := w.Act
		for i := len(c.Lineage) - 2; i >= 0; i-- {
			tail.Act = &jose.Actor{Sub: c.Lineage[i]}
			tail = tail.Act
		}
	} else {
		w.Sub = agent
		ctx.UserEmail = c.UserEmail
	}
	w.BAP = ctx
	if c.CnfJKT != "" {
		w.Cnf = &jose.Confirmation{JKT: c.CnfJKT}
	}
	if c.TokenUse != "workstation" {
		d := jose.OperationDetail{
			Type: jose.OperationDetailType, Locations: []string{c.Aud}, Identifier: c.Resource,
			ResourceLimits: c.ResourceLimits, PolicyVersion: c.PolicyVersion, Caveats: c.Caveats,
		}
		if c.Action != "" {
			d.Actions = []string{c.Action}
		}
		if c.Constraints != nil {
			d.Limits = &jose.Limits{MaxUses: c.Constraints.MaxUses, MaxAmount: c.Constraints.MaxAmount}
		}
		for _, b := range c.UseBudgets {
			d.UseBudgets = append(d.UseBudgets, jose.UseBudget{GrantID: b.GrantID, MaxUses: b.MaxUses})
		}
		w.AuthorizationDetails = []jose.OperationDetail{d}
	}
	if c.StatusURI != "" {
		w.Status = &jose.StatusRef{StatusList: jose.StatusListRef{Idx: c.StatusIdx, URI: c.StatusURI}}
	}
	return w
}

// fromWire converts a standard claim set back to GrantClaims.
func fromWire(w *jose.GrantToken) *GrantClaims {
	c := &GrantClaims{
		GrantID: w.Jti, Sub: w.Sub, Iss: w.Iss, Aud: w.Aud, Iat: w.Iat, Exp: w.Exp, SessionID: w.Sid,
		Scopes: strings.Fields(w.Scope),
	}
	if c.Scopes == nil {
		c.Scopes = []string{}
	}
	if ctx := w.BAP; ctx != nil {
		c.TokenUse, c.AuthorityEpoch, c.AgentID, c.AppID = ctx.TokenUse, ctx.AuthorityEpoch, ctx.AgentID, ctx.AppID
		c.InstanceID, c.SPIFFEID, c.AgentName, c.EnvProfile = ctx.InstanceID, ctx.SPIFFEID, ctx.AgentName, ctx.EnvProfile
		c.BinaryHash, c.UserEmail, c.Department, c.Groups = ctx.BinaryHash, ctx.UserEmail, ctx.Department, ctx.Groups
		c.AuthMode, c.IdPProvider = ctx.AuthMode, ctx.IdPProvider
		c.ParentGrantID, c.ParentSessionID, c.RootGrantID = ctx.ParentGrantID, ctx.ParentSessionID, ctx.RootGrantID
		c.RootAgentID, c.ParentAgentID, c.Lineage = ctx.RootAgentID, ctx.ParentAgentID, ctx.Lineage
		c.LineageTree, c.Depth, c.TaskID = ctx.LineageTree, ctx.Depth, ctx.TaskID
		c.Instance, c.ParentInstance, c.Assurance = ctx.Instance, ctx.ParentInstance, ctx.Assurance
		c.IdentityTier = ctx.IdentityTier
		if len(ctx.Containment) > 0 {
			var containment types.Containment
			if json.Unmarshal(ctx.Containment, &containment) == nil {
				c.Containment = containment
			}
		}
	}
	if w.Act != nil {
		c.UserEmail = w.Sub
		c.Sub = w.Act.Sub
	}
	// Inside the control plane Sub stays the registered workstation, which revocation and audit match.
	if w.BAP != nil && w.BAP.Host != "" {
		c.Sub = w.BAP.Host
	}
	if w.Cnf != nil {
		c.CnfJKT = w.Cnf.JKT
	}
	if d := w.Operation(); d != nil {
		if len(d.Actions) > 0 {
			c.Action = d.Actions[0]
		}
		c.Resource, c.ResourceLimits, c.PolicyVersion, c.Caveats = d.Identifier, d.ResourceLimits, d.PolicyVersion, d.Caveats
		if d.Limits != nil {
			c.Constraints = &types.GrantConstraints{MaxUses: d.Limits.MaxUses, MaxAmount: d.Limits.MaxAmount}
		}
		for _, b := range d.UseBudgets {
			c.UseBudgets = append(c.UseBudgets, UseBudget{GrantID: b.GrantID, MaxUses: b.MaxUses})
		}
	}
	if w.Status != nil {
		c.StatusIdx, c.StatusURI = w.Status.StatusList.Idx, w.Status.StatusList.URI
	}
	return c
}

// PresenterJKT returns the RFC 9449 thumbprint of an enrolled agent's public
// key (standard base64 of a raw Ed25519 key), or "" when it has none.
func PresenterJKT(publicKey string) string {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return ""
	}
	jwk, err := jose.PublicJWK(ed25519.PublicKey(raw))
	if err != nil {
		return ""
	}
	return jwk.Kid
}

// StatusListToken returns this run's Token Status List as a signed JWT, with
// one bit per grant (1 = revoked). epoch must be this run's; a list of an
// earlier run is gone, and a verifier that cannot fetch a list refuses the
// grants on it.
func (tm *TokenMinter) StatusListToken(epoch string, now time.Time) (string, error) {
	if epoch != tm.authorityEpoch {
		return "", errors.New("unknown status list")
	}
	// Every gateway fetches this list. Building it walks all grants under the lock that grant use
	// also takes, so the signed list is reused until a revocation, until the grants outgrow it, or
	// for 30 seconds. It is sized in blocks, so that a new grant does not invalidate it.
	const block = 8192
	tm.mu.Lock()
	size := (tm.nextStatusIdx/block + 1) * block
	generation := tm.revocations
	if c := tm.statusCache; c != nil && c.generation == generation && c.size == size && now.Sub(c.built) < 30*time.Second && !now.Before(c.built) {
		tm.mu.Unlock()
		return c.token, nil
	}
	bits := make([]byte, size/8)
	for grantID, idx := range tm.statusIdx {
		if tm.revokedLocked(grantID) {
			bits[idx/8] |= 1 << (idx % 8)
		}
	}
	uri := tm.issuer + "/oauth2/status/" + tm.authorityEpoch
	tm.mu.Unlock()

	var buf bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	_, _ = zw.Write(bits)
	_ = zw.Close()
	claims := map[string]any{
		"sub": uri,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"ttl": 30,
		"status_list": map[string]any{
			"bits": 1,
			"lst":  base64.RawURLEncoding.EncodeToString(buf.Bytes()),
		},
	}
	key, kid := tm.grantSigner()
	token, err := jose.SignJSON(key, map[string]any{"typ": jose.TypStatusList, "kid": kid}, claims)
	if err != nil {
		return "", err
	}
	tm.mu.Lock()
	// A revocation that landed while this list was being signed is not in it, so it is not kept.
	if tm.revocations == generation {
		tm.statusCache = &signedStatusList{token: token, generation: generation, size: size, built: now}
	}
	tm.mu.Unlock()
	return token, nil
}

// signedStatusList is a status list token and the state it was built from.
type signedStatusList struct {
	token      string
	generation uint64
	size       int
	built      time.Time
}

// revokedLocked reports whether a grant or an ancestor is revoked. The caller
// holds tm.mu.
func (tm *TokenMinter) revokedLocked(grantID string) bool {
	if _, ok := tm.revokedGrants[grantID]; ok {
		return true
	}
	if p := tm.grantParent[grantID]; p != "" {
		if _, ok := tm.revokedGrants[p]; ok {
			return true
		}
	}
	if r := tm.grantRoot[grantID]; r != "" {
		if _, ok := tm.revokedGrants[r]; ok {
			return true
		}
	}
	return false
}
