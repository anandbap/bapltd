package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// SetFederatedBundles configures external SPIFFE trust-domain JWKS bundles (for example from a
// SPIRE server) whose JWT-SVIDs can be exchanged for BAP execution grants at POST /oauth2/token.
func (s *Server) SetFederatedBundles(bundles map[string]jose.JWKS) {
	s.federatedMu.Lock()
	defer s.federatedMu.Unlock()
	cp := make(map[string]jose.JWKS, len(bundles))
	for td, b := range bundles {
		td = strings.TrimSpace(td)
		if td != "" {
			cp[td] = jose.JWKS{Keys: append([]jose.JWK(nil), b.Keys...)}
		}
	}
	s.federatedBundles = cp
}

// federatedBundleFor prefers what SPIRE last said over what the operator configured.
func (s *Server) federatedBundleFor(trustDomain string) (jose.JWKS, bool) {
	s.federatedMu.RLock()
	live, ok := s.liveBundles[trustDomain]
	fresh := time.Since(s.liveAt) < maxBundleAge
	s.federatedMu.RUnlock()
	if ok && fresh {
		return live, true
	}
	return s.staticBundleFor(trustDomain)
}

func (s *Server) staticBundleFor(trustDomain string) (jose.JWKS, bool) {
	s.federatedMu.RLock()
	b, ok := s.federatedBundles[trustDomain]
	s.federatedMu.RUnlock()
	if ok {
		return b, true
	}
	raw := strings.TrimSpace(os.Getenv("BAP_FEDERATED_SPIFFE_BUNDLES"))
	if raw == "" {
		return jose.JWKS{}, false
	}
	var parsed map[string]jose.JWKS
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return jose.JWKS{}, false
	}
	s.SetFederatedBundles(parsed)
	s.federatedMu.RLock()
	b, ok = s.federatedBundles[trustDomain]
	s.federatedMu.RUnlock()
	return b, ok
}

// federatedFingerprint is what an approval of a federated workload names: its SPIFFE ID, since there
// is no code here to hash.
func federatedFingerprint(spiffeID string) string {
	sum := sha256.Sum256([]byte("spiffe-id:" + spiffeID))
	return hex.EncodeToString(sum[:])
}

// tryFederatedSVIDExchange checks whether subjectToken is a JWT-SVID from a configured federated
// SPIFFE trust domain (e.g. SPIRE in Kubernetes) and exchanges it for a DPoP-bound BAP grant.
// Returns true if it handled the HTTP response (success or error), false if no federated bundle
// matches the token's trust domain.
func (s *Server) tryFederatedSVIDExchange(w http.ResponseWriter, r *http.Request, f url.Values, subjectToken string) bool {
	j, err := jose.Parse(subjectToken)
	if err != nil {
		return false
	}
	var unverified struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(j.Payload, &unverified) != nil || !strings.HasPrefix(unverified.Sub, "spiffe://") {
		return false
	}
	rest := strings.TrimPrefix(unverified.Sub, "spiffe://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return false
	}
	td := rest[:slash]
	bundle, ok := s.federatedBundleFor(td)
	if !ok {
		return false
	}

	svidClaims, err := svid.VerifyFederated(subjectToken, bundle, s.minter.Issuer(), td, time.Now())
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "federated JWT-SVID rejected: "+err.Error())
		return true
	}
	if s.policyStore != nil && s.fleetFrozen() {
		s.auditRefusal(layerKillSwitch, "TOKEN_EXCHANGE", "federated "+svidClaims.Sub, "Fleet is frozen")
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Fleet is frozen")
		return true
	}

	if !mayExchange(svidClaims.Sub) {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "this SPIFFE ID may not get grants (BAP_SPIFFE_GRANT_IDS)")
		return true
	}

	// Bind the resulting BAP grant to the caller's DPoP key.
	dpopRes, err := jose.VerifyDPoP(r.Header.Get("DPoP"), http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", "", time.Now(), authz.DPoPWindow)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
		return true
	}
	if err := s.minter.MarkDPoPUsed(dpopRes.JKT, dpopRes.Claims.Jti, dpopRes.Claims.Iat); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
		return true
	}

	var details []jose.OperationDetail
	if err := json.Unmarshal([]byte(f.Get("authorization_details")), &details); err != nil || len(details) != 1 || details[0].Type != jose.OperationDetailType {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details", "exactly one authorization_details entry of type "+jose.OperationDetailType+" is required")
		return true
	}
	d := details[0]
	if len(d.Actions) > 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details", "one action per grant")
		return true
	}
	audience := f.Get("resource")
	if audience == "" && len(d.Locations) == 1 {
		audience = d.Locations[0]
	}
	action := ""
	if len(d.Actions) == 1 {
		action = d.Actions[0]
	}
	if action == "" || d.Identifier == "" || authz.CheckBoundedTarget(nil, action, d.Identifier) != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_authorization_details", "name one action and one identifier; neither may cover everything")
		return true
	}
	var constraints *types.GrantConstraints
	if d.Limits != nil {
		constraints = &types.GrantConstraints{MaxUses: d.Limits.MaxUses, MaxAmount: d.Limits.MaxAmount}
	}

	sum := sha256.Sum256([]byte(svidClaims.Sub))
	agentID := "fed-" + hex.EncodeToString(sum[:8])
	b64Pub := ""
	if rawJWK, err := json.Marshal(dpopRes.JWK); err == nil {
		// Derive raw 32-byte public key when Ed25519 so MintGrant sets cnf.jkt.
		if dpopRes.JWK.Kty == "OKP" && dpopRes.JWK.Crv == "Ed25519" {
			if raw, derr := base64.RawURLEncoding.DecodeString(dpopRes.JWK.X); derr == nil {
				b64Pub = base64.StdEncoding.EncodeToString(raw)
			}
		}
		_ = rawJWK
	}
	// The workload gets an instance of its own, so the grant rules apply to it and revoking the
	// instance revokes its grants, on whichever node they were issued.
	var inst *instances.Instance
	for _, known := range s.instances.List(agentID) {
		if known.JKT == dpopRes.JKT {
			inst = &known
			break
		}
	}
	// A JWT-SVID names no key, so it stays with the first one that shows it: it is recorded on every
	// use, and a key with no instance here may only bring one nobody has shown before. Hash what was
	// signed, since an ECDSA signature can be re-encoded without breaking it.
	if s.durable == nil {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "federated exchange needs a database (--durable)")
		return true
	}
	parts := strings.Split(subjectToken, ".")
	used := sha256.Sum256([]byte("bap/federated-svid\x00" + parts[0] + "." + parts[1]))
	fresh, err := s.recordProof(used[:], time.Now().Add(24*time.Hour))
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
		return true
	}
	if !fresh && inst == nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "this JWT-SVID has already been used with another key; fetch a new one")
		return true
	}
	if inst == nil {
		key := b64Pub
		if key == "" {
			raw, _ := json.Marshal(dpopRes.JWK)
			key = base64.StdEncoding.EncodeToString(raw)
		}
		inst, err = s.instances.Register(instances.Request{Host: agentID, Definition: "federated-" + td, JKT: dpopRes.JKT, PublicKey: key, Claim: instances.AssuranceProcess,
			Fingerprint: federatedFingerprint(svidClaims.Sub)})
		if err != nil {
			writeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
			return true
		}
	}
	if !s.instances.Usable(inst.ID) {
		s.recordAgentCall(inst, action, d.Identifier, f.Get("session_id"), "Instance is revoked", nil)
		writeOAuthError(w, http.StatusForbidden, "access_denied", errInstanceRevoked.Error())
		return true
	}
	// Being listed lets a workload ask. An admin still approves it, like any other agent.
	caller := policy.RoleCaller{Name: inst.Definition, Fingerprint: inst.Fingerprint, Host: inst.Host}
	if decision, _ := s.policyStore.AgentDecision(caller); decision == policy.DecisionUnknown && !s.stillTrusted(inst) {
		if _, err := s.policyStore.RequestAgentApproval(caller, svidClaims.Sub); err != nil {
			writeOAuthError(w, http.StatusForbidden, "access_denied", "agent approval required: the request could not be recorded: "+err.Error())
			return true
		}
	}
	if reason := s.grantRuleRefusal(inst, action, d.Identifier); reason != "" {
		s.recordAgentCall(inst, action, d.Identifier, f.Get("session_id"), reason, nil)
		writeOAuthError(w, http.StatusForbidden, "access_denied", reason)
		return true
	}
	// A federated workload has no profile, so only a task for every environment covers it.
	taskID, taskReason := s.taskRefusal(f.Get("session_id"), action, "")
	if taskReason != "" {
		s.recordAgentCall(inst, action, d.Identifier, f.Get("session_id"), taskReason, nil)
		writeOAuthError(w, http.StatusForbidden, "access_denied", taskReason)
		return true
	}
	federatedAgent := &types.RegisteredAgent{
		AgentID:         agentID,
		AppID:           td,
		InstanceID:      svidClaims.Sub,
		SPIFFEID:        svidClaims.Sub,
		AgentName:       "federated-spiffe-workload",
		PublicKey:       b64Pub,
		Status:          types.StatusActive,
		PermittedScopes: []string{action, "resource:" + d.Identifier},
	}
	bundlePolicy := s.policyStore.GetBundle()
	policyVersion := "v0"
	if s.policyStore != nil {
		policyVersion = "v" + strings.TrimSpace(bundlePolicy.Digest)
	}
	use := s.accessFor(inst, action, d.Identifier)
	token, _, grantID, err := s.minter.MintGrant(
		federatedAgent,
		"",
		[]string{action}, // the form's scope is ignored: a grant covers the operation it names
		f.Get("session_id"),
		action,
		d.Identifier,
		constraints,
		policyVersion,
		audience,
		authz.ForInstance(inst.ID, "", inst.Assurance, inst.Tier),
		authz.NotAfter(use.until),
		authz.ForTask(taskID),
		func(c *authz.GrantClaims) {
			if c.CnfJKT == "" {
				c.CnfJKT = dpopRes.JKT
			}
		},
	)
	if err != nil {
		s.recordAgentCall(inst, action, d.Identifier, f.Get("session_id"), "Failed to mint grant: "+err.Error(), nil)
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Failed to mint grant: "+err.Error())
		return true
	}
	s.auditTaskGrant(taskID, grantID, f.Get("session_id"))
	issued, _ := s.minter.Verify(token)
	s.instances.RecordGrant(inst.ID, issued.GrantID, time.Unix(issued.Exp, 0))
	s.auditAccessGrant(use, inst.ID, grantID)
	s.recordAgentCall(inst, action, d.Identifier, f.Get("session_id"), "",
		&types.AcquireGrantResponse{Token: token, GrantID: grantID, ExpiresAt: time.Unix(issued.Exp, 0)})
	ttl := int(time.Until(time.Unix(issued.Exp, 0)).Seconds())
	if ttl < 0 {
		ttl = 0
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":      token,
		"issued_token_type": types.RFC8693TokenTypeAccessToken,
		"token_type":        "DPoP",
		"expires_in":        ttl,
		"scope":             strings.Join(issued.Scopes, " "),
		"spiffe_id":         svidClaims.Sub,
	})
	return true
}
