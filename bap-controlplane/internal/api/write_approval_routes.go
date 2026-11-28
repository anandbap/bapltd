package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/writeapproval"
	"bap-controlplane/pkg/types"
)

const (
	approverCookieName = "bap_approver_session"
	// approverStateCookie ties a sign-in to the browser that started it.
	approverStateCookie = "bap_approver_state"
	approverAuthPath    = "/api/v1/write-approvals/auth/"
)

type approverAuthState struct {
	Verifier  string
	Nonce     string
	CreatedAt time.Time
}

type approverSession struct {
	Email    string   `json:"email"`
	Roles    []string `json:"roles,omitempty"`
	AuthTime int64    `json:"auth_time"`
	IssuedAt int64    `json:"iat"`
	Exp      int64    `json:"exp"`
}

var (
	approverStateMu sync.Mutex
	approverStates  = map[string]approverAuthState{}

	approverCookieKeyOnce sync.Once
	approverCookieKey     []byte
)

func getApproverCookieKey() []byte {
	approverCookieKeyOnce.Do(func() {
		if k := strings.TrimSpace(os.Getenv("BAP_APPROVER_SESSION_KEY")); len(k) >= 32 {
			approverCookieKey = []byte(k)
			return
		}
		approverCookieKey = make([]byte, 32)
		if _, err := rand.Read(approverCookieKey); err != nil {
			panic("writeapproval: no random source for approver session key")
		}
	})
	return approverCookieKey
}

func (s *Server) registerWriteApprovalRoutes() {
	s.mux.HandleFunc("/write-approvals", s.handleWriteApprovalUI)
	s.mux.HandleFunc("/api/v1/write-approvals", s.handleListWriteApprovals)
	s.mux.HandleFunc("/api/v1/write-approvals/", s.handleWriteApprovalDecision)
	s.mux.HandleFunc("/api/v1/write-approvals/auth/start", s.handleApproverOIDCStart)
	s.mux.HandleFunc("/api/v1/write-approvals/auth/callback", s.handleApproverOIDCCallback)
}

func (s *Server) writeApprovalSettings() policy.WriteApprovalSettings {
	if s.policyStore != nil {
		return s.policyStore.WriteApproval()
	}
	return policy.WriteApprovalSettings{Approver: policy.ApproverOtherPerson, SignInMaxAgeSeconds: int(policy.DefaultSignInMaxAge.Seconds())}
}

func (s *Server) degradedWriteEnforced() bool {
	if s.policyStore != nil && s.policyStore.WriteApproval().Enforce {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("BAP_ENFORCE_DEGRADED_WRITE_APPROVAL")), "true")
}

func isWriteAction(reqAction, grantAction string) bool {
	a := strings.ToLower(strings.TrimSpace(reqAction))
	if a == "" {
		a = strings.ToLower(strings.TrimSpace(grantAction))
	}
	if a == "" {
		return true
	}
	if strings.HasPrefix(a, "http:get") || strings.HasPrefix(a, "http:head") || strings.HasPrefix(a, "http:options") {
		return false
	}
	if strings.HasSuffix(a, ".read") || strings.HasSuffix(a, ":read") || a == "get" {
		return false
	}
	return true
}

func signApproverCookie(sess approverSession) string {
	payload, _ := json.Marshal(sess)
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, getApproverCookieKey())
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig
}

func parseApproverCookie(r *http.Request) (*approverSession, error) {
	c, err := r.Cookie(approverCookieName)
	if err != nil || c.Value == "" {
		return nil, errors.New("approver sign-in required")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed approver session")
	}
	mac := hmac.New(sha256.New, getApproverCookieKey())
	mac.Write([]byte(parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return nil, errors.New("invalid approver session signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid approver session encoding")
	}
	var sess approverSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, errors.New("invalid approver session payload")
	}
	now := time.Now().UTC().Unix()
	if sess.Email == "" || (sess.Exp > 0 && now >= sess.Exp) {
		return nil, errors.New("approver session expired")
	}
	return &sess, nil
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func discoverOIDC(issuer string) (oidcDiscovery, error) {
	var disc oidcDiscovery
	base := strings.TrimRight(issuer, "/")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(base + "/.well-known/openid-configuration")
	if err != nil {
		return disc, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return disc, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		return disc, err
	}
	return disc, nil
}

// handleApproverOIDCStart begins an OIDC Authorization Code + PKCE sign-in for a write approver.
func (s *Server) handleApproverOIDCStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	cfg := s.GetOIDCConfig()
	if cfg.IssuerURL == "" || cfg.ClientID == "" {
		writeError(w, http.StatusServiceUnavailable, "OIDC issuer_url and client_id must be configured for approver sign-in")
		return
	}
	if approverRole() == "" {
		writeError(w, http.StatusServiceUnavailable, "BAP_OIDC_APPROVER_ROLE must name the role that may approve writes")
		return
	}
	disc, err := discoverOIDC(cfg.IssuerURL)
	if err != nil || disc.AuthorizationEndpoint == "" {
		writeError(w, http.StatusBadGateway, "Unable to discover OIDC authorization endpoint")
		return
	}
	state := randomURLToken(24)
	verifier := randomURLToken(32)
	nonce := randomURLToken(24)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	approverStateMu.Lock()
	now := time.Now().UTC()
	for k, v := range approverStates {
		if now.Sub(v.CreatedAt) > 10*time.Minute {
			delete(approverStates, k)
		}
	}
	approverStates[state] = approverAuthState{Verifier: verifier, Nonce: nonce, CreatedAt: now}
	approverStateMu.Unlock()

	redirectURI := approverRedirectURI(r)
	maxAge := policy.DefaultSignInMaxAge
	if s.policyStore != nil {
		maxAge = time.Duration(s.policyStore.WriteApproval().SignInMaxAgeSeconds) * time.Second
	}
	http.SetCookie(w, &http.Cookie{
		Name:     approverStateCookie,
		Value:    state,
		Path:     approverAuthPath,
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid profile email"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"max_age":               {fmt.Sprintf("%d", int(maxAge.Seconds()))},
		"prompt":                {"login"},
	}
	http.Redirect(w, r, disc.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

func approverRedirectURI(r *http.Request) string {
	scheme := "http"
	if requestIsHTTPS(r) {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%scallback", scheme, r.Host, approverAuthPath)
}

// approverRole is the role or group an approver must hold. Without one nobody can approve.
func approverRole() string {
	return strings.TrimSpace(os.Getenv("BAP_OIDC_APPROVER_ROLE"))
}

// checkApprover applies the rules an approver must meet beyond a valid ID token.
func checkApprover(claims *oidcIDClaims, allowedDomains []string) error {
	role := approverRole()
	holds := false
	for _, held := range append(append([]string{}, claims.Roles...), claims.Groups...) {
		if role != "" && strings.EqualFold(held, role) {
			holds = true
		}
	}
	if !holds {
		return errors.New("approver lacks the required role")
	}
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("BAP_OIDC_APPROVER_REQUIRE_MFA")), "false") {
		mfa := false
		for _, method := range claims.AMR {
			mfa = mfa || strings.EqualFold(method, "mfa")
		}
		if !mfa {
			return errors.New("the sign-in does not report multi-factor authentication (amr)")
		}
	}
	// Providers that omit the claim are accepted; an explicit denial is not.
	if v := strings.ToLower(fmt.Sprint(claims.EmailVerified)); v == "false" {
		return errors.New("the identity provider reports the email address as unverified")
	}
	if len(allowedDomains) > 0 {
		email := strings.ToLower(claims.Email)
		for _, domain := range allowedDomains {
			if strings.HasSuffix(email, "@"+strings.ToLower(domain)) {
				return nil
			}
		}
		return errors.New("approver email domain is not allowed")
	}
	return nil
}

// handleApproverOIDCCallback exchanges the authorization code, verifies the ID token signature,
// issuer, audience, nonce, expiry, and auth_time, and issues an HttpOnly approver session cookie.
func (s *Server) handleApproverOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		writeError(w, http.StatusBadRequest, "code and state are required")
		return
	}
	if c, err := r.Cookie(approverStateCookie); err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		writeError(w, http.StatusForbidden, "This sign-in was not started in this browser")
		return
	}
	approverStateMu.Lock()
	st, ok := approverStates[state]
	delete(approverStates, state)
	approverStateMu.Unlock()
	if !ok || time.Since(st.CreatedAt) > 10*time.Minute {
		writeError(w, http.StatusForbidden, "Invalid or expired OIDC state")
		return
	}

	cfg := s.GetOIDCConfig()
	disc, err := discoverOIDC(cfg.IssuerURL)
	if err != nil || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		writeError(w, http.StatusBadGateway, "Unable to discover OIDC token or JWKS endpoint")
		return
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {approverRedirectURI(r)},
		"client_id":     {cfg.ClientID},
		"code_verifier": {st.Verifier},
	}
	if secret := strings.TrimSpace(os.Getenv("BAP_OIDC_CLIENT_SECRET")); secret != "" {
		form.Set("client_secret", secret)
	}
	tokResp, err := (&http.Client{Timeout: 5 * time.Second}).PostForm(disc.TokenEndpoint, form)
	if err != nil {
		writeError(w, http.StatusBadGateway, "OIDC token exchange failed")
		return
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		writeError(w, http.StatusUnauthorized, "OIDC token exchange rejected")
		return
	}
	var tokBody struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokBody); err != nil || tokBody.IDToken == "" {
		writeError(w, http.StatusUnauthorized, "OIDC response missing id_token")
		return
	}

	claims, err := verifyOIDCIDToken(tokBody.IDToken, disc.JWKSURI, cfg.IssuerURL, cfg.ClientID, st.Nonce)
	if err != nil {
		writeError(w, http.StatusForbidden, "ID token verification failed: "+err.Error())
		return
	}
	maxAge := policy.DefaultSignInMaxAge
	if s.policyStore != nil {
		maxAge = time.Duration(s.policyStore.WriteApproval().SignInMaxAgeSeconds) * time.Second
	}
	now := time.Now().UTC().Unix()
	if claims.AuthTime == 0 || now-claims.AuthTime > int64(maxAge.Seconds()) {
		writeError(w, http.StatusForbidden, "Approver sign-in is too old; re-authentication required")
		return
	}
	if err := checkApprover(claims, cfg.AllowedDomains); err != nil {
		writeError(w, http.StatusForbidden, "Approver sign-in refused: "+err.Error())
		return
	}

	sess := approverSession{
		Email:    claims.Email,
		Roles:    append(claims.Roles, claims.Groups...),
		AuthTime: claims.AuthTime,
		IssuedAt: now,
		Exp:      claims.AuthTime + int64(maxAge.Seconds()),
	}
	http.SetCookie(w, &http.Cookie{
		Name:     approverCookieName,
		Value:    signApproverCookie(sess),
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(maxAge.Seconds()),
	})
	http.SetCookie(w, &http.Cookie{Name: approverStateCookie, Path: approverAuthPath, MaxAge: -1})
	http.Redirect(w, r, "/write-approvals", http.StatusSeeOther)
}

type oidcIDClaims struct {
	Iss           string   `json:"iss"`
	Aud           any      `json:"aud"`
	Exp           int64    `json:"exp"`
	Iat           int64    `json:"iat"`
	AuthTime      int64    `json:"auth_time"`
	Nonce         string   `json:"nonce"`
	Email         string   `json:"email"`
	EmailVerified any      `json:"email_verified"`
	AMR           []string `json:"amr"`
	Roles         []string `json:"roles"`
	Groups        []string `json:"groups"`
}

func verifyOIDCIDToken(idToken, jwksURI, expectedIss, expectedAud, expectedNonce string) (*oidcIDClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, err
	}
	jwksResp, err := (&http.Client{Timeout: 5 * time.Second}).Get(jwksURI)
	if err != nil {
		return nil, err
	}
	defer jwksResp.Body.Close()
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	sigInput := []byte(parts[0] + "." + parts[1])
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	verified := false
	for _, k := range jwks.Keys {
		if hdr.Kid != "" && k.Kid != hdr.Kid {
			continue
		}
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
				sum := sha256.Sum256(sigInput)
				if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sigBytes) == nil {
					verified = true
				}
			}
		case "EC":
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 == nil && err2 == nil && k.Crv == "P-256" {
				pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
				sum := sha256.Sum256(sigInput)
				if ecdsa.VerifyASN1(pub, sum[:], sigBytes) {
					verified = true
				} else if len(sigBytes) == 64 {
					r := new(big.Int).SetBytes(sigBytes[:32])
					sv := new(big.Int).SetBytes(sigBytes[32:])
					if ecdsa.Verify(pub, sum[:], r, sv) {
						verified = true
					}
				}
			}
		case "OKP":
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			if err1 == nil && k.Crv == "Ed25519" && len(xb) == ed25519.PublicKeySize {
				if ed25519.Verify(ed25519.PublicKey(xb), sigInput, sigBytes) {
					verified = true
				}
			}
		}
		if verified {
			break
		}
	}
	if !verified {
		return nil, errors.New("signature not verified against JWKS")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims oidcIDClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	if strings.TrimRight(claims.Iss, "/") != strings.TrimRight(expectedIss, "/") {
		return nil, errors.New("issuer mismatch")
	}
	audMatch := false
	switch v := claims.Aud.(type) {
	case string:
		audMatch = v == expectedAud
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expectedAud {
				audMatch = true
			}
		}
	}
	if !audMatch {
		return nil, errors.New("audience mismatch")
	}
	if claims.Nonce != expectedNonce {
		return nil, errors.New("nonce mismatch")
	}
	now := time.Now().UTC().Unix()
	if claims.Exp <= now {
		return nil, errors.New("id_token expired")
	}
	if strings.TrimSpace(claims.Email) == "" {
		return nil, errors.New("email claim missing")
	}
	return &claims, nil
}

func (s *Server) handleListWriteApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if _, err := parseApproverCookie(r); err != nil && !s.isAdminViewer(r) {
		writeError(w, http.StatusUnauthorized, "Signed-in approver or admin credential required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"requests": s.writeApprovals.List(),
		"settings": s.writeApprovalSettings(),
	})
}

func (s *Server) handleWriteApprovalDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/write-approvals/")
	if !strings.HasSuffix(path, "/decide") {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	id := strings.TrimSuffix(path, "/decide")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusBadRequest, "invalid write approval ID")
		return
	}

	approver, err := parseApproverCookie(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Approver OIDC sign-in required: "+err.Error())
		return
	}
	maxAge := policy.DefaultSignInMaxAge
	setting := policy.WriteApprovalSettings{Approver: policy.ApproverOtherPerson, SignInMaxAgeSeconds: int(maxAge.Seconds())}
	if s.policyStore != nil {
		setting = s.policyStore.WriteApproval()
		maxAge = time.Duration(setting.SignInMaxAgeSeconds) * time.Second
	}
	if time.Now().UTC().Unix()-approver.AuthTime > int64(maxAge.Seconds()) {
		writeError(w, http.StatusUnauthorized, "Approver sign-in exceeded sign_in_max_age_seconds; sign in again")
		return
	}

	var body struct {
		Approve         bool `json:"approve"`
		LifetimeSeconds int  `json:"lifetime_seconds,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}

	// Enforce other_person vs requester_after_sign_in against the verified approver email.
	var target *writeapproval.Request
	for _, item := range s.writeApprovals.List() {
		if item.ID == id {
			c := item
			target = &c
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, writeapproval.ErrNotFound.Error())
		return
	}
	if body.Approve && setting.Approver == policy.ApproverOtherPerson {
		if strings.TrimSpace(target.Operation.UserEmail) == "" {
			writeError(w, http.StatusForbidden, "Organization policy (other_person) cannot be checked: the request names no requesting person")
			return
		}
		if strings.EqualFold(approver.Email, target.Operation.UserEmail) {
			writeError(w, http.StatusForbidden, "Organization policy (other_person) forbids approving your own degraded write")
			return
		}
	}

	decided, err := s.writeApprovals.Decide(id, body.Approve, approver.Email, time.Duration(body.LifetimeSeconds)*time.Second)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.auditStore != nil {
		decisionLabel := "DENIED"
		if body.Approve {
			decisionLabel = "APPROVED"
		}
		_, _ = s.auditStore.Ingest([]audit.Event{{
			EventID:     fmt.Sprintf("evt-wa-%s-%d", decided.ID, time.Now().UnixNano()),
			SessionID:   decided.Operation.SessionID,
			AgentID:     decided.Operation.Subject,
			UserEmail:   decided.Operation.UserEmail,
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Source:      "write_approval",
			Executable:  decided.Operation.Action,
			FullCommand: fmt.Sprintf("write-approval %s action=%s resource=%s digest=%s approver=%s", decisionLabel, decided.Operation.Action, decided.Operation.Resource, decided.Operation.Digest, approver.Email),
			Decision:    decisionLabel,
			Reason:      fmt.Sprintf("Degraded write %s by signed-in approver %s", strings.ToLower(decisionLabel), approver.Email),
		}})
	}
	writeJSON(w, http.StatusOK, decided)
}

func (s *Server) handleWriteApprovalUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	approver, err := parseApproverCookie(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>BAP Degraded-Write Approvals</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:32px}
table{border-collapse:collapse;width:100%;margin-top:16px}th,td{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}
th{background:#1e293b}button{padding:6px 12px;border:none;border-radius:6px;cursor:pointer;margin-right:6px}
.app{background:#10b981;color:#052e16}.den{background:#ef4444;color:#fff}.btn{display:inline-block;padding:8px 14px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:6px}</style></head><body>`)
	b.WriteString(`<h1>Degraded-Write Approvals (ADR-011)</h1>`)
	if err != nil {
		b.WriteString(`<p>Not signed in as an approver. <a class="btn" href="/api/v1/write-approvals/auth/start">Sign in with OIDC</a></p></body></html>`)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	b.WriteString(fmt.Sprintf(`<p>Signed in as <strong>%s</strong></p>`, html.EscapeString(approver.Email)))
	b.WriteString(`<table><thead><tr><th>ID</th><th>Requester</th><th>Session</th><th>Action</th><th>Resource</th><th>Request Digest</th><th>Status</th><th>Expires</th><th>Decision</th></tr></thead><tbody>`)
	for _, req := range s.writeApprovals.List() {
		b.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>`,
			html.EscapeString(req.ID),
			html.EscapeString(req.Operation.UserEmail),
			html.EscapeString(req.Operation.SessionID),
			html.EscapeString(req.Operation.Action),
			html.EscapeString(req.Operation.Resource),
			html.EscapeString(req.Operation.Digest),
			html.EscapeString(string(req.Status)),
			html.EscapeString(req.ExpiresAt.Format(time.RFC3339)),
		))
		if req.Status == writeapproval.Pending {
			idEsc := html.EscapeString(req.ID)
			b.WriteString(fmt.Sprintf(`<button class="app" onclick="decide('%s',true)">Approve</button><button class="den" onclick="decide('%s',false)">Deny</button>`, idEsc, idEsc))
		} else {
			b.WriteString(html.EscapeString(req.DecidedBy))
		}
		b.WriteString(`</td></tr>`)
	}
	b.WriteString(`</tbody></table><script>
async function decide(id, approve){
  const res = await fetch('/api/v1/write-approvals/'+encodeURIComponent(id)+'/decide',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({approve})});
  if(!res.ok){alert(await res.text());return;}
  location.reload();
}
</script></body></html>`)
	_, _ = w.Write([]byte(b.String()))
}

// checkDegradedWriteApproval enforces ADR-011 Step 5 when enabled: unapproved degraded writes
// require a request_digest and a matching single-use approval before the grant is consumed.
func (s *Server) checkDegradedWriteApproval(w http.ResponseWriter, token, action, resource, digest string) bool {
	if !s.degradedWriteEnforced() {
		return true
	}
	claims, err := s.minter.Verify(token)
	if err != nil || claims == nil {
		return true // let consumeActiveGrantWithDetails return the normal token error
	}
	if claims.Containment.Effective() != types.ContainmentNone {
		return true
	}
	if !isWriteAction(action, claims.Action) {
		return true
	}
	if digest == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "write_approval_required",
			"message": "Degraded write requires a request_digest",
		})
		return false
	}
	effAction := action
	if effAction == "" {
		effAction = claims.Action
	}
	effRes := recordedResource(resource)
	if effRes == "" {
		effRes = recordedResource(claims.Resource)
	}
	// A grant without an instance or session still needs an approvable identity. The prefixes keep
	// these apart from real IDs; a sessionless approval holds only for the grant that asked.
	instanceID := claims.InstanceID
	if instanceID == "" {
		instanceID = "agent:" + claims.Sub
	}
	sessionID := claims.SessionID
	if sessionID == "" {
		sessionID = "grant:" + claims.GrantID
	}
	op := writeapproval.Operation{
		Subject:    claims.Sub,
		InstanceID: instanceID,
		SessionID:  sessionID,
		UserEmail:  claims.UserEmail,
		Action:     effAction,
		Resource:   effRes,
		Digest:     digest,
	}
	if _, err := s.writeApprovals.Use(op, claims.GrantID); err == nil {
		return true
	}
	pending, openErr := s.writeApprovals.Open(op)
	if openErr != nil {
		writeError(w, http.StatusForbidden, "Degraded write approval unavailable: "+openErr.Error())
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error":             "write_approval_required",
		"write_approval_id": pending.ID,
		"status":            pending.Status,
		"review_url":        "/write-approvals",
		"message":           "Degraded write requires human approval before execution",
	})
	return false
}
