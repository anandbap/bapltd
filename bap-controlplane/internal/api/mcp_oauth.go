package api

// Sign-in for ordinary MCP clients (MCP authorization specification, OAuth 2.1).
//
// An MCP client sends a person here. The person agrees to the client, signs in at the company's own
// identity provider, and the client gets a token for one MCP server and the tools the configuration
// allows that person. The BAP gateway asks this control plane about the token on every tool call.
//
//	GET/POST /oauth2/authorize   consent, then off to the identity provider
//	GET      /oauth2/callback    back from it: one-time code to the client
//	POST     /oauth2/token       grant_type=authorization_code with PKCE
//	POST     /oauth2/introspect  what the gateway asks
//
// Nothing here exists until the console or BAP_MCP_CONFIG sets it up. These tokens are bearer tokens: they are not
// grants, no other endpoint accepts them, and they are short-lived.

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/setup"
	"bap-controlplane/internal/writeapproval"
	"bap-controlplane/pkg/jose"
)

const (
	mcpTokenPrefix  = "bap_mcp_"
	mcpStateCookie  = "bap_mcp_signin"
	mcpSignInTime   = 10 * time.Minute
	mcpCodeTime     = time.Minute
	mcpDefaultToken = 15 * time.Minute
	mcpMaxToken     = time.Hour
	mcpBearerToken  = 5 * time.Minute
)

type mcpRule struct {
	Groups []string `json:"groups"`
	Emails []string `json:"emails"`
	Tools  []string `json:"tools"` // "*" is every tool
}

type mcpResource struct {
	Resource     string    `json:"resource"` // the MCP server's URL at the gateway
	Name         string    `json:"name"`
	TokenMinutes int       `json:"token_minutes"`
	Allow        []mcpRule `json:"allow"`
	// Gateway and Backend are set for a server that a gateway takes from the console.
	Gateway string `json:"gateway,omitempty"`
	Backend string `json:"backend,omitempty"`
}

type mcpClient struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

type mcpConfig struct {
	Resources []mcpResource `json:"resources"`
	Clients   []mcpClient   `json:"clients"`
	// Scopes asked of the identity provider. Default "openid profile email".
	Scopes string `json:"scopes"`
	// Hosts whose client ID metadata documents are fetched. Empty means only the clients above.
	ClientMetadataHosts []string `json:"client_metadata_hosts"`
}

// mcpRequest is what a client asked for, carried through the sign-in in signed values.
type mcpRequest struct {
	ClientID    string `json:"c"`
	ClientName  string `json:"n"`
	RedirectURI string `json:"r"`
	State       string `json:"s,omitempty"`
	Challenge   string `json:"h"`
	Resource    string `json:"a"`
	Nonce       string `json:"o,omitempty"`
	Expires     int64  `json:"x"`
}

// mcpGrant is what a code or a token says.
type mcpGrant struct {
	mcpRequest
	Subject string   `json:"u"`
	Email   string   `json:"e,omitempty"`
	Groups  []string `json:"g,omitempty"`
	ID      string   `json:"i"`
	// JKT is the thumbprint of the client's key when the token is bound to one (DPoP).
	JKT string `json:"k,omitempty"`
}

// mcpCall is what the gateway says about the request that presented the token.
type mcpCall struct {
	ID, Fields, Digest string
	Batched            bool // the request holds more than one tool call
	// Recheck asks whether a stream the gateway already admitted may stay open.
	Recheck      bool
	DPoP, Method string
}

// LoadMCPConfig turns on sign-in for MCP clients. It needs a database (a code is used once) and a
// configured identity provider.
func (s *Server) LoadMCPConfig(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := parseMCPConfig(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if s.durable == nil {
		return errors.New("MCP sign-in needs a database: start with --durable")
	}
	if len(cfg.Resources) == 0 {
		return errors.New("MCP sign-in needs at least one resource")
	}
	s.mcp = cfg
	return nil
}

// parseMCPConfig checks MCP settings, from the file or the console.
func parseMCPConfig(raw []byte) (*mcpConfig, error) {
	var cfg mcpConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	for _, res := range cfg.Resources {
		u, err := url.Parse(res.Resource)
		if err != nil || u.Host == "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
			return nil, fmt.Errorf("MCP resource %q must be an https URL (http only on localhost)", res.Resource)
		}
		if res.Backend != "" {
			// The server behind the gateway often has no certificate of its own, so http is allowed.
			b, err := url.Parse(res.Backend)
			if err != nil || b.Host == "" || b.User != nil || (b.Scheme != "https" && b.Scheme != "http") {
				return nil, fmt.Errorf("MCP server %q: the backend must be an http or https URL without a password", res.Resource)
			}
		}
	}
	for _, c := range cfg.Clients {
		for _, uri := range c.RedirectURIs {
			if !validRedirectURI(uri) {
				return nil, fmt.Errorf("MCP client %q: redirect URI %q must be https, or http on localhost", c.ClientID, uri)
			}
		}
	}
	return &cfg, nil
}

// mcpSettings is the console's MCP settings, or else the file's, or nil. Read it once per request,
// so one request never sees two versions. Settings that cannot be read serve no MCP server.
func (s *Server) mcpSettings() *mcpConfig {
	section, ok := s.setup.Get(setup.MCP)
	if !ok {
		return s.mcp
	}
	cfg, err := parseMCPConfig(section.Data)
	if err != nil {
		log.Printf("[SECURITY] the MCP settings cannot be used, so every MCP server is refused: %v", err)
		return &mcpConfig{}
	}
	return cfg
}

// MCPInConsole reports that the console holds the MCP settings, so BAP_MCP_CONFIG is not read.
func (s *Server) MCPInConsole() bool {
	_, ok := s.setup.Get(setup.MCP)
	return ok
}

func loopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && u.Fragment == "" && u.User == nil &&
		(u.Scheme == "https" || u.Scheme == "http" && loopbackHost(u.Hostname()))
}

// redirectMatches compares exactly, except that a localhost listener may use any port (RFC 8252).
func redirectMatches(registered []string, got string) bool {
	if !validRedirectURI(got) {
		return false
	}
	g, _ := url.Parse(got)
	for _, r := range registered {
		if r == got {
			return true
		}
		want, err := url.Parse(r)
		if err == nil && want.Scheme == "http" && g.Scheme == "http" && loopbackHost(want.Hostname()) &&
			want.Hostname() == g.Hostname() && want.Path == g.Path && want.RawQuery == g.RawQuery {
			return true
		}
	}
	return false
}

func (c *mcpConfig) resource(id string) (mcpResource, bool) {
	for _, r := range c.Resources {
		if r.Resource == id {
			return r, true
		}
	}
	return mcpResource{}, false
}

// tools lists what the rules give this person.
func (r mcpResource) tools(email string, groups []string) []string {
	var out []string
	for _, rule := range r.Allow {
		match := slices.ContainsFunc(rule.Emails, func(e string) bool { return email != "" && strings.EqualFold(e, email) }) ||
			slices.ContainsFunc(rule.Groups, func(g string) bool { return slices.Contains(groups, g) })
		if match {
			out = append(out, rule.Tools...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// publicOnly refuses a connection to an address inside this network, after the name is resolved, so
// a client ID cannot be used to reach internal services.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return errors.New("client metadata must be on a public address")
	}
	return nil
}

var clientMetadataHTTP = &http.Client{
	Timeout:       5 * time.Second,
	Transport:     &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second, Control: publicOnly}).DialContext},
	CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") },
}

// client looks up a registered client, or reads its metadata document when its ID is a URL on an
// allowed host.
func (c *mcpConfig) client(id string) (mcpClient, error) {
	for _, known := range c.Clients {
		if known.ClientID == id {
			return known, nil
		}
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Path == "" || u.Path == "/" || u.Fragment != "" || u.User != nil ||
		!slices.Contains(c.ClientMetadataHosts, u.Host) {
		return mcpClient{}, errors.New("unknown client_id")
	}
	resp, err := clientMetadataHTTP.Get(id)
	if err != nil {
		return mcpClient{}, fmt.Errorf("client metadata: %w", err)
	}
	defer resp.Body.Close()
	var doc mcpClient
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc) != nil {
		return mcpClient{}, errors.New("client metadata document could not be read")
	}
	if doc.ClientID != id || doc.ClientName == "" || len(doc.RedirectURIs) == 0 {
		return mcpClient{}, errors.New("client metadata document does not describe this client")
	}
	return doc, nil
}

// seal signs a value for one purpose; open reads it back.
func (s *Server) seal(purpose string, v any) string {
	raw, _ := json.Marshal(v)
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + keyed(s.mcpKey(purpose), body)
}

func (s *Server) open(purpose, sealed string, v any) bool {
	body, mac, ok := strings.Cut(sealed, ".")
	if !ok || subtle.ConstantTimeCompare([]byte(mac), []byte(keyed(s.mcpKey(purpose), body))) != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	return err == nil && json.Unmarshal(raw, v) == nil
}

// The issuer is part of the key, so a value from one deployment or tenant means nothing to another.
func (s *Server) mcpKey(purpose string) string {
	return s.minter.DeriveKey("bap/mcp/" + purpose + "/v1\x00" + s.minter.Issuer())
}

var mcpConsentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<meta charset="utf-8"><title>Allow access</title>
<style>` + pageStyle + `body>*{max-width:32rem}</style>
<h1>Allow {{.Client}}?</h1>
<p><b>{{.Client}}</b> wants to use <b>{{.Resource}}</b> as you.</p>
<p>After you sign in, you are sent back to <b>{{.Host}}</b>. Continue only if you started this yourself.</p>
<form method="post" action="/oauth2/authorize"><input type="hidden" name="request" value="{{.Request}}"><button>Continue to sign in</button></form>`))

func (s *Server) handleMCPAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		s.mcpConsent(w, r)
	case http.MethodPost:
		s.mcpToIdentityProvider(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// mcpRedirect sends the answer, good or bad, to a redirect URI that has already been checked.
func (s *Server) mcpRedirect(w http.ResponseWriter, r *http.Request, redirectURI, state string, answer url.Values) {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	for k, v := range answer {
		q[k] = v
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", s.minter.Issuer())
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) mcpConsent(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	settings := s.mcpSettings()
	client, err := settings.client(q.Get("client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Until the redirect URI is known to be the client's, errors are shown here and go nowhere.
	redirectURI := q.Get("redirect_uri")
	if !redirectMatches(client.RedirectURIs, redirectURI) {
		writeError(w, http.StatusBadRequest, "redirect_uri is not registered for this client")
		return
	}
	fail := func(code, description string) {
		s.mcpRedirect(w, r, redirectURI, q.Get("state"), url.Values{"error": {code}, "error_description": {description}})
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "response_type must be code")
		return
	}
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
		fail("invalid_request", "PKCE with S256 is required")
		return
	}
	res, ok := settings.resource(q.Get("resource"))
	if !ok {
		fail("invalid_target", "resource must name an MCP server this control plane protects")
		return
	}
	sealed := s.seal("request", mcpRequest{ClientID: client.ClientID, ClientName: client.ClientName, RedirectURI: redirectURI,
		State: q.Get("state"), Challenge: q.Get("code_challenge"), Resource: res.Resource, Expires: time.Now().Add(mcpSignInTime).Unix()})
	// The cookie ties the button to the browser that saw this page: another site cannot press it.
	s.mcpCookie(w, r, sealed)
	u, _ := url.Parse(redirectURI)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	name := res.Name
	if name == "" {
		name = res.Resource
	}
	_ = mcpConsentPage.Execute(w, map[string]string{"Client": client.ClientName, "Resource": name, "Host": u.Host, "Request": sealed})
}

func (s *Server) mcpCookie(w http.ResponseWriter, r *http.Request, value string) {
	sum := sha256.Sum256([]byte(value))
	http.SetCookie(w, &http.Cookie{Name: mcpStateCookie, Value: base64.RawURLEncoding.EncodeToString(sum[:]), Path: "/oauth2/",
		HttpOnly: true, Secure: requestIsHTTPS(r) || strings.HasPrefix(s.minter.Issuer(), "https://"), SameSite: http.SameSiteLaxMode, MaxAge: int(mcpSignInTime.Seconds())})
}

func mcpCookieMatches(r *http.Request, value string) bool {
	c, err := r.Cookie(mcpStateCookie)
	sum := sha256.Sum256([]byte(value))
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) == 1
}

// mcpVerifier is the PKCE verifier of BAP's own sign-in at the identity provider.
func (s *Server) mcpVerifier(state string) string {
	return keyed(s.mcpKey("upstream-verifier"), state)
}

func (s *Server) mcpToIdentityProvider(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	sealed := r.PostFormValue("request")
	var req mcpRequest
	if !s.open("request", sealed, &req) || time.Now().Unix() > req.Expires || !mcpCookieMatches(r, sealed) {
		writeError(w, http.StatusForbidden, "This sign-in expired or was not started in this browser. Start again from your client.")
		return
	}
	cfg := s.GetOIDCConfig()
	disc, err := discoverOIDC(cfg.IssuerURL)
	if err != nil || disc.AuthorizationEndpoint == "" {
		writeError(w, http.StatusBadGateway, "The identity provider could not be reached")
		return
	}
	req.Nonce = randomURLToken(24)
	state := s.seal("upstream-state", req)
	s.mcpCookie(w, r, state)
	challenge := sha256.Sum256([]byte(s.mcpVerifier(state)))
	scopes := s.mcpSettings().Scopes
	if scopes == "" {
		scopes = "openid profile email"
	}
	sep := "?"
	if strings.Contains(disc.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	http.Redirect(w, r, disc.AuthorizationEndpoint+sep+url.Values{
		"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {s.minter.Issuer() + "/oauth2/callback"},
		"scope": {scopes}, "state": {state}, "nonce": {req.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound)
}

func (s *Server) handleMCPCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	var req mcpRequest
	if !s.open("upstream-state", state, &req) || time.Now().Unix() > req.Expires || !mcpCookieMatches(r, state) {
		writeError(w, http.StatusForbidden, "This sign-in expired or was not started in this browser. Start again from your client.")
		return
	}
	fail := func(code, description string) {
		s.mcpRedirect(w, r, req.RedirectURI, req.State, url.Values{"error": {code}, "error_description": {description}})
	}
	if q.Get("code") == "" {
		fail("access_denied", "sign-in was not completed")
		return
	}
	who, err := s.oidcUser(q.Get("code"), s.minter.Issuer()+"/oauth2/callback", s.mcpVerifier(state), req.Nonce)
	if err != nil {
		log.Printf("[bapcontrolplane] MCP sign-in: %v", err)
		fail("access_denied", "the sign-in could not be verified")
		return
	}
	if !s.mcpUserActive(who) {
		fail("access_denied", "MCP user authority unavailable or revoked")
		return
	}
	settings := s.mcpSettings()
	res, ok := settings.resource(req.Resource)
	if !ok || len(res.tools(who.Email, who.Groups)) == 0 {
		fail("access_denied", "no access rule allows this account to use this server")
		return
	}
	// The code and token carry only the groups a rule reads, so they stay small.
	named := map[string]bool{}
	for _, one := range settings.Resources {
		for _, rule := range one.Allow {
			for _, g := range rule.Groups {
				named[g] = true
			}
		}
	}
	who.Groups = slices.DeleteFunc(who.Groups, func(g string) bool { return !named[g] })
	req.Expires = time.Now().Add(mcpCodeTime).Unix()
	who.mcpRequest, who.ID = req, randomURLToken(18)
	s.mcpRedirect(w, r, req.RedirectURI, req.State, url.Values{"code": {s.seal("code", who)}})
}

// oidcUser trades the identity provider's code for a verified ID token.
func (s *Server) oidcUser(code, redirectURI, verifier, nonce string) (mcpGrant, error) {
	cfg := s.GetOIDCConfig()
	disc, err := discoverOIDC(cfg.IssuerURL)
	if err != nil || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		return mcpGrant{}, errors.New("identity provider discovery failed")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"client_id": {cfg.ClientID}, "code_verifier": {verifier}}
	if secret := strings.TrimSpace(os.Getenv("BAP_OIDC_CLIENT_SECRET")); secret != "" {
		form.Set("client_secret", secret)
	}
	resp, err := idpClient(10*time.Second).PostForm(disc.TokenEndpoint, form)
	if err != nil {
		return mcpGrant{}, err
	}
	defer resp.Body.Close()
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokens) != nil || tokens.IDToken == "" {
		return mcpGrant{}, fmt.Errorf("identity provider refused the code (status %d)", resp.StatusCode)
	}
	claims, err := verifyOIDCIDToken(tokens.IDToken, disc.JWKSURI, cfg.IssuerURL, cfg.ClientID, nonce)
	if err != nil {
		return mcpGrant{}, err
	}
	// The signature is checked above; this reads the claims whose names are configurable.
	all := map[string]any{}
	parts := strings.Split(tokens.IDToken, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &all) != nil {
		return mcpGrant{}, errors.New("unreadable ID token")
	}
	who := mcpGrant{Subject: fmt.Sprint(all["sub"]), Email: claims.Email, Groups: claims.Groups}
	if cfg.ClaimGroups != "" && cfg.ClaimGroups != "groups" {
		who.Groups = nil
		list, _ := all[cfg.ClaimGroups].([]any)
		for _, g := range list {
			if name, ok := g.(string); ok {
				who.Groups = append(who.Groups, name)
			}
		}
	}
	// An address the provider says is unverified must not match a rule by name.
	if v := fmt.Sprint(claims.EmailVerified); v == "false" {
		who.Email = ""
	}
	if len(cfg.AllowedDomains) > 0 && !slices.ContainsFunc(cfg.AllowedDomains, func(d string) bool {
		return d != "" && strings.HasSuffix(strings.ToLower(who.Email), "@"+strings.ToLower(d))
	}) {
		return mcpGrant{}, errors.New("account is not in an allowed domain")
	}
	return who, nil
}

// handleMCPToken redeems a code. It runs on the locked path, so the code is used once across nodes.
func (s *Server) mcpUserActive(who mcpGrant) bool {
	return s.sessionStore != nil && strings.TrimSpace(who.Subject) != "" &&
		!s.sessionStore.IsUserRevoked(who.Subject) &&
		(who.Email == "" || !s.sessionStore.IsUserRevoked(who.Email))
}

func (s *Server) handleMCPToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	f := r.PostForm
	var who mcpGrant
	if !s.open("code", f.Get("code"), &who) || time.Now().Unix() > who.Expires {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code is invalid or expired")
		return
	}
	verifier := sha256.Sum256([]byte(f.Get("code_verifier")))
	if f.Get("client_id") != who.ClientID || f.Get("redirect_uri") != who.RedirectURI ||
		subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(verifier[:])), []byte(who.Challenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id, redirect_uri or code_verifier does not match the code")
		return
	}
	if !s.mcpUserActive(who) {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "MCP user authority unavailable or revoked")
		return
	}
	if f.Get("resource") != who.Resource {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource must be the one the code was issued for")
		return
	}
	if s.policyStore.GetBundle().KillSwitch {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Fleet is frozen")
		return
	}
	res, ok := s.mcpSettings().resource(who.Resource)
	tools := res.tools(who.Email, who.Groups)
	if !ok || len(tools) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "no access rule allows this account any longer")
		return
	}
	used := sha256.Sum256([]byte("bap/mcp-code\x00" + who.ID))
	fresh, err := s.recordProof(used[:], time.Unix(who.Expires, 0).Add(time.Minute))
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the code could not be recorded; retry")
		return
	}
	if !fresh {
		s.auditMCP(who, "", "denied", "Authorization code used twice")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code has already been used")
		return
	}
	ttl := mcpDefaultToken
	if res.TokenMinutes > 0 {
		ttl = min(time.Duration(res.TokenMinutes)*time.Minute, mcpMaxToken)
	}
	// A client that proves a key gets a token only that key can use. A bearer token works for whoever
	// copies it, so it lives at most five minutes.
	tokenType := "Bearer"
	who.JKT = ""
	if proof := r.Header.Get("DPoP"); proof != "" {
		dpop, err := jose.VerifyDPoP(proof, http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", "", time.Now(), authz.DPoPWindow)
		if err == nil {
			err = s.minter.MarkDPoPUsed(dpop.JKT, dpop.Claims.Jti, dpop.Claims.Iat)
		}
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
			return
		}
		who.JKT, tokenType = dpop.JKT, "DPoP"
	} else {
		ttl = min(ttl, mcpBearerToken)
	}
	who.Expires, who.ID = time.Now().Add(ttl).Unix(), randomURLToken(18)
	who.Challenge, who.State, who.Nonce = "", "", ""
	s.auditMCP(who, "", "allowed", "Signed in")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": mcpTokenPrefix + s.seal("token", who), "token_type": tokenType, "expires_in": int(ttl.Seconds()),
	})
}

// introspectMCP answers the gateway. With bap_action it says whether this token may call that tool.
// The rules are read again each time, so removing a rule takes effect at once.
func (s *Server) introspectMCP(w http.ResponseWriter, token, tool string, calls ...mcpCall) {
	var call mcpCall
	if len(calls) > 0 {
		call = calls[0]
	}
	inactive := func(reason string) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": reason})
	}
	var who mcpGrant
	settings := s.mcpSettings()
	if settings == nil || !s.open("token", strings.TrimPrefix(token, mcpTokenPrefix), &who) || time.Now().Unix() > who.Expires {
		inactive("token is invalid or expired")
		return
	}
	if !s.mcpUserActive(who) {
		inactive("MCP user authority unavailable or revoked")
		return
	}
	if s.policyStore.GetBundle().KillSwitch {
		inactive("Fleet is frozen")
		return
	}
	res, ok := settings.resource(who.Resource)
	tools := res.tools(who.Email, who.Groups)
	if !ok || len(tools) == 0 {
		inactive("no access rule allows this account any longer")
		return
	}
	// A key-bound token works only with a fresh proof by that key for this request. The gateway asks
	// once without a tool, which is where the proof is used up, and then once for each tool.
	if who.JKT != "" && !(call.Recheck && tool == "") {
		dpop, err := jose.VerifyDPoP(call.DPoP, call.Method, who.Resource, mcpTokenPrefix+strings.TrimPrefix(token, mcpTokenPrefix), who.JKT, time.Now(), authz.DPoPWindow)
		if err == nil && tool == "" {
			err = s.minter.MarkDPoPUsed(dpop.JKT, dpop.Claims.Jti, dpop.Claims.Iat)
		}
		if err != nil {
			inactive("this token is bound to a key, and the request does not prove it")
			return
		}
	}
	if tool != "" {
		refused := func(reason string) {
			s.auditMCP(who, tool, "denied", reason, call.ID)
			writeJSON(w, http.StatusOK, map[string]any{"active": true, "aud": who.Resource, "bap_allowed": false, "bap_reason": reason})
		}
		if !slices.Contains(tools, "*") && !slices.Contains(tools, tool) {
			refused("no access rule allows this tool")
			return
		}
		if reason := s.mcpCallRefusal(who, tool, call); reason != "" {
			refused(reason)
			return
		}
		s.auditMCP(who, tool, "allowed", "Tool call", call.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active": true, "aud": who.Resource, "sub": who.Subject, "username": who.Email, "client_id": who.ClientID,
		"exp": who.Expires, "iss": s.minter.Issuer(), "scope": strings.Join(tools, " "), "bap_allowed": true,
	})
}

func callSuffix(ids []string) string {
	if len(ids) == 0 || ids[0] == "" {
		return ""
	}
	return " call_id=" + auditName(ids[0])
}

// auditName keeps a tool name, which the client chooses, short and free of control characters.
func auditName(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
	return v[:min(len(v), 100)]
}

// mcpCallRefusal applies the call rules to one tool call, and spends the person's approval of it
// when the rules ask for one.
func (s *Server) mcpCallRefusal(who mcpGrant, tool string, call mcpCall) string {
	rules, err := s.matchingCallRules("mcp:"+tool, who.Resource)
	if err != nil {
		return err.Error()
	}
	for _, rule := range rules {
		if rule.KeyBoundOnly && who.JKT == "" {
			return "this tool needs a token bound to the client's key; a bearer token may not call it"
		}
	}
	detail, err := checkCallFields(rules, call.Fields)
	if err != nil {
		return err.Error()
	}
	each, otherPerson := approvesEachTime(rules)
	if !each {
		return ""
	}
	if call.Batched {
		return "a tool that needs approval must be the only tool call in its request"
	}
	op := writeapproval.Operation{
		Subject: who.Subject, InstanceID: "mcp:" + who.ClientID, SessionID: "mcp:" + who.Subject, UserEmail: who.Email,
		Action: "mcp:" + auditName(tool), Resource: who.Resource, Digest: call.Digest, Detail: detail, OtherPerson: otherPerson,
	}
	s.callMu.Lock()
	defer s.callMu.Unlock()
	if _, err := s.writeApprovals.Use(op, "mcp-call:"+firstNonEmpty(call.ID, who.ID)); err == nil {
		return ""
	}
	pending, err := s.writeApprovals.Open(op)
	if err != nil {
		return "approval unavailable: " + err.Error()
	}
	return "a person must approve this call at /dashboard/#inbox, request " + pending.ID
}

func (s *Server) auditMCP(who mcpGrant, tool, decision, what string, callID ...string) {
	if s.auditStore == nil {
		return
	}
	action := "mcp.sign_in"
	if tool != "" {
		action = "mcp:" + auditName(tool)
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID: "mcp-" + randomURLToken(12), Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Source: "controlplane-mcp",
		UserID: who.Subject, UserEmail: who.Email, AgentID: who.ClientID, Executable: action, Decision: decision,
		FullCommand: what + ": " + action + " on " + who.Resource + callSuffix(callID),
	}})
}
