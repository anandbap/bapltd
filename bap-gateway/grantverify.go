package main

// Grant verification at the resource server (ADR-012). A grant is an RFC 9068
// access token. The gateway verifies it with the issuer's published key set
// (never a shared secret), checks iss, aud, exp and nbf, verifies the DPoP
// proof against cnf.jkt (RFC 9449), and for requests with a body or a
// destination header, an HTTP Message Signature (RFC 9421) by the same key
// over the method, target URI, Authorization and Content-Digest (RFC 9530).

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"bap-gateway/internal/httptransport"
	"bap-gateway/internal/jose"
)

// proofWindow bounds the age of DPoP proofs and message signatures.
const proofWindow = 60 * time.Second

// defaultAudience is the audience of grants whose request named none. Set
// --audience (or BAP_GATEWAY_AUDIENCE) to this gateway's URL in deployments.
const defaultAudience = "urn:bap:gateway"

var errNoGrant = errors.New("missing BAP grant")

// grantToken returns the token of "Authorization: DPoP <t>", or of
// "Authorization: Bearer <t>" (accepted so an unbound grant gets a precise
// refusal, not a missing-token one).
func grantToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	for _, scheme := range []string{"DPoP ", "Bearer "} {
		if len(h) > len(scheme) && strings.EqualFold(h[:len(scheme)], scheme) {
			return strings.TrimSpace(h[len(scheme):])
		}
	}
	return ""
}

// challenge sets the RFC 9449 / RFC 9728 WWW-Authenticate header of a 401.
func challenge(cfg GatewayConfig, w http.ResponseWriter, r *http.Request, errCode string) {
	v := `DPoP algs="EdDSA ES256", resource_metadata="` + publicBase(cfg, r) + `/.well-known/oauth-protected-resource"`
	if errCode != "" {
		v += `, error="` + errCode + `"`
	}
	w.Header().Set("WWW-Authenticate", v)
}

// publicBase is the scheme and host clients use to reach this gateway.
func publicBase(cfg GatewayConfig, r *http.Request) string {
	if cfg.PublicURL != "" {
		return strings.TrimRight(cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// requestURL is the absolute URI of the request as the client addressed it,
// which DPoP htu and the signed @target-uri are compared with.
func requestURL(cfg GatewayConfig, r *http.Request) string {
	return publicBase(cfg, r) + r.URL.RequestURI()
}

func audienceOf(cfg GatewayConfig) string {
	if cfg.Audience != "" {
		return cfg.Audience
	}
	return defaultAudience
}

// ---------------------------------------------------------------------------
// Issuer keys and metadata

type issuerState struct {
	mu          sync.Mutex
	set         jose.JWKS
	fetched     time.Time
	lastRefresh time.Time
	issuer      string
}

var issuers sync.Map // control plane / jwks source -> *issuerState

func issuerFor(cfg GatewayConfig) *issuerState {
	key := cfg.ControlPlane + "\x00" + cfg.IssuerJWKS + "\x00" + cfg.Issuer
	v, _ := issuers.LoadOrStore(key, &issuerState{})
	return v.(*issuerState)
}

func fetchJSON(u string, out any) error {
	client := httptransport.New(3 * time.Second)
	resp, err := client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// keys returns the issuer's key set. A token with an unknown kid triggers a
// refresh at most every 30 seconds, so a rotated key is picked up quickly.
func (st *issuerState) keys(cfg GatewayConfig, refresh bool) (jose.JWKS, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	stale := time.Since(st.fetched) > 5*time.Minute
	if len(st.set.Keys) > 0 && !stale && !(refresh && time.Since(st.lastRefresh) > 30*time.Second) {
		return st.set, nil
	}
	st.lastRefresh = time.Now()
	var set jose.JWKS
	src := cfg.IssuerJWKS
	if src == "" {
		src = cfg.ControlPlane + "/.well-known/jwks.json"
	}
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		err = fetchJSON(src, &set)
	} else {
		var raw []byte
		if raw, err = os.ReadFile(src); err == nil {
			err = json.Unmarshal(raw, &set)
		}
	}
	if err != nil || len(set.Keys) == 0 {
		if len(st.set.Keys) > 0 && !stale {
			return st.set, nil
		}
		return jose.JWKS{}, fmt.Errorf("issuer keys unavailable from %s: %v", src, err)
	}
	st.set, st.fetched = set, time.Now()
	return set, nil
}

// issuerID is the expected "iss": --issuer, or the control plane's RFC 8414
// metadata.
func (st *issuerState) issuerID(cfg GatewayConfig) (string, error) {
	if cfg.Issuer != "" {
		return strings.TrimRight(cfg.Issuer, "/"), nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.issuer != "" {
		return st.issuer, nil
	}
	var meta struct {
		Issuer string `json:"issuer"`
	}
	if err := fetchJSON(cfg.ControlPlane+"/.well-known/oauth-authorization-server", &meta); err != nil || meta.Issuer == "" {
		return "", fmt.Errorf("issuer metadata unavailable; set --issuer: %v", err)
	}
	st.issuer = meta.Issuer
	return st.issuer, nil
}

// ---------------------------------------------------------------------------
// Token Status List

type statusList struct {
	bits    []byte
	expires time.Time
}

var (
	statusMu    sync.Mutex
	statusCache = map[string]statusList{}
)

// revoked reports a grant's status-list bit. A list that cannot be fetched or
// verified fails closed: the grant is refused.
func revoked(cfg GatewayConfig, uri string, idx int) (bool, error) {
	statusMu.Lock()
	cached, ok := statusCache[uri]
	statusMu.Unlock()
	// A grant issued after the cached list was fetched has an index past its
	// end; the list is fetched again rather than the grant refused.
	if !ok || time.Now().After(cached.expires) || idx/8 >= len(cached.bits) {
		list, err := fetchStatusList(cfg, uri)
		if err != nil {
			return false, err
		}
		statusMu.Lock()
		statusCache[uri] = list
		statusMu.Unlock()
		cached = list
	}
	if idx < 0 || idx/8 >= len(cached.bits) {
		return false, fmt.Errorf("status index %d outside the status list", idx)
	}
	return cached.bits[idx/8]&(1<<(idx%8)) != 0, nil
}

func fetchStatusList(cfg GatewayConfig, uri string) (statusList, error) {
	iss, err := issuerFor(cfg).issuerID(cfg)
	if err != nil {
		return statusList{}, err
	}
	if !strings.HasPrefix(uri, iss+"/") {
		return statusList{}, fmt.Errorf("status list %s is not served by the issuer", uri)
	}
	// The list is fetched from the control plane the gateway is configured
	// with, under the issuer's path, so a gateway that reaches the control
	// plane by another name still finds it.
	fetchURL := uri
	if cfg.ControlPlane != "" {
		fetchURL = strings.TrimRight(cfg.ControlPlane, "/") + strings.TrimPrefix(uri, iss)
	}
	client := httptransport.New(3 * time.Second)
	resp, err := client.Get(fetchURL)
	if err != nil {
		return statusList{}, fmt.Errorf("status list unavailable: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusList{}, fmt.Errorf("status list unavailable (HTTP %d); the grant's issuer run may have ended", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	j, err := jose.Parse(strings.TrimSpace(string(raw)))
	if err != nil || j.HeaderString("typ") != jose.TypStatusList {
		return statusList{}, errors.New("status list is not a statuslist+jwt")
	}
	set, err := issuerFor(cfg).keys(cfg, false)
	if err != nil {
		return statusList{}, err
	}
	if _, err := j.VerifyWithSet(set); err != nil {
		// Retry once with a forced JWKS refresh in case the issuer rotated its signing key.
		if fresh, ferr := issuerFor(cfg).keys(cfg, true); ferr == nil {
			if _, err2 := j.VerifyWithSet(fresh); err2 == nil {
				err = nil
			}
		}
		if err != nil {
			return statusList{}, fmt.Errorf("status list signature: %v", err)
		}
	}
	var c struct {
		Sub        string `json:"sub"`
		Exp        int64  `json:"exp"`
		TTL        int    `json:"ttl"`
		StatusList struct {
			Bits int    `json:"bits"`
			Lst  string `json:"lst"`
		} `json:"status_list"`
	}
	if err := json.Unmarshal(j.Payload, &c); err != nil || c.Sub != uri || c.StatusList.Bits != 1 {
		return statusList{}, errors.New("status list claims do not match")
	}
	if c.Exp <= 0 || time.Now().Unix() >= c.Exp {
		return statusList{}, errors.New("status list expired or missing exp")
	}
	compressed, err := base64.RawURLEncoding.DecodeString(c.StatusList.Lst)
	if err != nil {
		return statusList{}, errors.New("status list encoding")
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return statusList{}, errors.New("status list compression")
	}
	bits, err := io.ReadAll(io.LimitReader(zr, 16<<20))
	if err != nil {
		return statusList{}, errors.New("status list compression")
	}
	ttl := time.Duration(c.TTL) * time.Second
	if ttl <= 0 || ttl > 5*time.Minute {
		ttl = 30 * time.Second
	}
	return statusList{bits: bits, expires: time.Now().Add(ttl)}, nil
}

// ---------------------------------------------------------------------------
// DPoP replay cache

// A proof is accepted from 5s before its iat until proofWindow after it, so IDs are kept a little
// longer than that. A million per generation is about 14,000 requests/s sustained.
var dpopSeen = newReplayCache(proofWindow+10*time.Second, 1_000_000)

// ---------------------------------------------------------------------------
// The verification

// verifiedGrant is a grant that passed every local check.
type verifiedGrant struct {
	Claims *TokenClaims
	DPoP   string // the proof, forwarded to the control plane in central mode
	HTU    string
}

// claimsFromWire maps the standard claim set to the gateway's view.
func claimsFromWire(w *jose.GrantToken) *TokenClaims {
	c := &TokenClaims{
		Iss: w.Iss, Aud: w.Aud, Iat: w.Iat, Exp: w.Exp, GrantID: w.Jti, Sub: w.Agent(),
		SessionID: w.Sid, Scopes: strings.Fields(w.Scope),
	}
	if ctx := w.BAP; ctx != nil {
		c.TokenUse, c.AppID, c.InstanceID, c.SPIFFEID = ctx.TokenUse, ctx.AppID, ctx.InstanceID, ctx.SPIFFEID
		c.AgentName, c.EnvProfile = ctx.AgentName, ctx.EnvProfile
		c.ParentGrantID, c.RootGrantID, c.RootAgentID = ctx.ParentGrantID, ctx.RootGrantID, ctx.RootAgentID
		c.ParentAgentID, c.Lineage, c.LineageTree, c.Depth = ctx.ParentAgentID, ctx.Lineage, ctx.LineageTree, ctx.Depth
		c.Instance, c.Assurance, c.IdentityTier = ctx.Instance, ctx.Assurance, ctx.IdentityTier
	}
	if w.Cnf != nil {
		c.CnfJKT = w.Cnf.JKT
	}
	if d := w.Operation(); d != nil {
		if len(d.Actions) > 0 {
			c.Action = d.Actions[0]
		}
		c.Resource, c.ResourceLimits, c.PolicyVersion = d.Identifier, d.ResourceLimits, d.PolicyVersion
		if d.Limits != nil && (d.Limits.MaxUses > 0 || d.Limits.MaxAmount > 0) {
			c.Constraints, _ = json.Marshal(d.Limits)
		}
		if len(d.UseBudgets) > 0 {
			c.HasAncestorBudgets = true
		}
	}
	if w.Status != nil {
		c.StatusIdx, c.StatusURI = w.Status.StatusList.Idx, w.Status.StatusList.URI
	}
	return c
}

// verifyGrantRequest performs the stateless checks on a request: token
// signature and claims, DPoP, and the message signature. extraSigned names
// headers the guard acts on, which must then be covered by the signature.
func verifyGrantRequest(cfg GatewayConfig, r *http.Request, token string, extraSigned ...string) (*verifiedGrant, error) {
	return verifyTokenRequest(cfg, r, token, jose.TypAccessToken, extraSigned...)
}

// verifyTokenRequest does those checks for a token of type want: a grant or an identity token.
func verifyTokenRequest(cfg GatewayConfig, r *http.Request, token, want string, extraSigned ...string) (*verifiedGrant, error) {
	j, err := jose.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("malformed grant: %v", err)
	}
	if typ := j.HeaderString("typ"); typ != want {
		return nil, fmt.Errorf("token type %q is not an RFC 9068 access token", typ)
	}
	st := issuerFor(cfg)
	set, err := st.keys(cfg, false)
	if err != nil {
		return nil, err
	}
	if _, ok := set.Find(j.HeaderString("kid")); !ok {
		if set, err = st.keys(cfg, true); err != nil {
			return nil, err
		}
	}
	if _, err := j.VerifyWithSet(set); err != nil {
		return nil, fmt.Errorf("grant signature does not verify with the issuer's keys: %v", err)
	}
	var w jose.GrantToken
	if err := json.Unmarshal(j.Payload, &w); err != nil {
		return nil, errors.New("failed to parse grant claims")
	}
	iss, err := st.issuerID(cfg)
	if err != nil {
		return nil, err
	}
	if w.Iss != iss {
		return nil, fmt.Errorf("grant issuer %q is not the trusted issuer", w.Iss)
	}
	if w.Aud != audienceOf(cfg) {
		return nil, fmt.Errorf("grant audience %q is not this gateway (%s)", w.Aud, audienceOf(cfg))
	}
	now := time.Now().Unix()
	if w.Exp == 0 || now >= w.Exp {
		return nil, fmt.Errorf("BAP grant expired at %s", time.Unix(w.Exp, 0).Format(time.RFC3339))
	}
	if w.Nbf > now+5 {
		return nil, errors.New("BAP grant is not yet valid")
	}
	claims := claimsFromWire(&w)
	if claims.TokenUse == "workstation" {
		return nil, errors.New("workstation identity is not an execution grant")
	}
	if (claims.TokenUse == identityUse) != (want == jose.TypIdentity) {
		return nil, errors.New("the token's type and use do not match")
	}
	if claims.CnfJKT == "" {
		return nil, errors.New("grant is not bound to a key (cnf.jkt); re-enroll with an instance proof key")
	}

	// Every grant belongs to one agent instance. A grant with no instance was bound to the workstation's
	// shared key, so any process of that OS user could use it; the issuer no longer mints those, and this
	// gateway refuses any that were minted before.
	if claims.Instance == "" {
		return nil, errors.New("grant is not bound to an agent instance: run the agent with `bapedge identity run`")
	}
	if err := checkAssurance(cfg.MinAssurance, claims.Assurance); err != nil {
		return nil, err
	}
	if err := checkIdentityTier(cfg.RequireIdentity, claims.IdentityTier); err != nil {
		return nil, err
	}

	htu := requestURL(cfg, r)
	proof := r.Header.Get("DPoP")
	res, err := jose.VerifyDPoP(proof, r.Method, htu, token, claims.CnfJKT, time.Now(), proofWindow)
	if err != nil {
		return nil, err
	}
	if err := dpopSeen.mark(res.JKT, res.Claims.Jti, time.Now()); err != nil {
		return nil, err
	}

	// Requests whose body or destination header the gateway acts on must be
	// signed by the same key over those parts.
	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, maxDigestBody+1))
		if err != nil {
			return nil, err
		}
		r.Body = replayedBody{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
		if len(body) > maxDigestBody {
			return nil, errors.New("request body exceeds the signed-request limit")
		}
	}
	required := []string{"@method", "@target-uri", "authorization"}
	if len(body) > 0 {
		required = append(required, "content-digest")
	}
	for _, h := range extraSigned {
		if r.Header.Get(h) != "" {
			required = append(required, strings.ToLower(h))
		}
	}
	// Require RFC 9421 whenever there is a body, extra signed headers, a query string
	// (DPoP strips query params from htu), or the caller presented Signature-Input.
	if len(required) > 3 || r.URL.RawQuery != "" || r.Header.Get("Signature-Input") != "" {
		if len(body) > 0 {
			if err := jose.CheckContentDigest(r.Header.Get("Content-Digest"), body); err != nil {
				return nil, err
			}
		}
		signed, err := jose.VerifyRequest(res.Key, r.Method, htu, r.Header, required, time.Now(), proofWindow)
		if err != nil {
			return nil, err
		}
		if signed.KeyID != "" && signed.KeyID != claims.CnfJKT {
			return nil, errors.New("request signature keyid does not match grant cnf.jkt")
		}
	}
	return &verifiedGrant{Claims: claims, DPoP: proof, HTU: htu}, nil
}

// introspectUse asks the control plane (RFC 7662 introspection with bap_use)
// to match the grant, re-verify the presenter and spend one use.
func introspectUse(cfg GatewayConfig, token string, v *verifiedGrant, method, action, resource, sessionID, requestDigest string) (*TokenClaims, error) {
	form := url.Values{
		"token": {token}, "token_type_hint": {"access_token"}, "bap_use": {"true"},
		"bap_dpop": {v.DPoP}, "bap_htm": {method}, "bap_htu": {v.HTU},
		"bap_action": {action}, "bap_resource": {resource}, "bap_session_id": {sessionID},
	}
	if requestDigest != "" {
		form.Set("bap_request_digest", requestDigest)
	}
	if cfg.CallFields != "" {
		form.Set("bap_fields", cfg.CallFields)
	}
	return askControlPlane(cfg, "/oauth2/introspect", form)
}

// askControlPlane posts form as this gateway and returns the claims of an active answer.
func askControlPlane(cfg GatewayConfig, path string, form url.Values) (*TokenClaims, error) {
	req, err := http.NewRequest(http.MethodPost, cfg.ControlPlane+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tok := cfg.GatewayToken
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("BAP_GATEWAY_TOKEN"))
	}
	if tok != "" {
		req.Header.Set("X-BAP-Gateway-Token", tok)
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := httptransport.New(8 * time.Second).Do(req) // longer than a frozen control-plane node holds the lock
	if err != nil {
		return nil, errors.New("central grant consumption unavailable; access denied")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control plane rejected grant (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Active bool   `json:"active"`
		Reason string `json:"bap_reason"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("central grant consumption returned an invalid response; access denied")
	}
	if !out.Active {
		if out.Reason == "" {
			out.Reason = "grant is not active"
		}
		return nil, fmt.Errorf("control plane rejected grant (HTTP 403): %s", out.Reason)
	}
	var w jose.GrantToken
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, errors.New("central grant consumption returned an invalid response; access denied")
	}
	return claimsFromWire(&w), nil
}

// protectedResourceMetadata serves RFC 9728 metadata for this gateway.
func protectedResourceMetadata(cfg GatewayConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		iss, _ := issuerFor(cfg).issuerID(cfg)
		servers := []string{}
		if iss != "" {
			servers = append(servers, iss)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":                              audienceOf(cfg),
			"authorization_servers":                 servers,
			"bearer_methods_supported":              []string{"header"},
			"dpop_bound_access_tokens_required":     true,
			"dpop_signing_alg_values_supported":     []string{jose.AlgEdDSA, jose.AlgES256},
			"authorization_details_types_supported": []string{jose.OperationDetailType},
			"resource_signing_alg_values_supported": []string{jose.AlgEdDSA},
		})
	}
}
