package authz

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

type grantUsage struct {
	consumedAt time.Time
	usesCount  int
}

type TokenMinter struct {
	authorityEpoch    string
	issuerKey         ed25519.PrivateKey
	publicJWK         jose.JWK
	workstationKey    *mldsa.PrivateKey // ML-DSA-65; nil when this build has no ML-DSA
	workstationJWK    jose.JWK
	signWorkstationPQ bool              // set at startup by SetWorkstationSignature
	grantKeyPQ        *mldsa.PrivateKey // ML-DSA-65; nil when this build has no ML-DSA
	grantJWKPQ        jose.JWK
	signGrantsPQ      bool   // set at startup by SetGrantSignature
	revocations       uint64 // counts grants revoked, so cached status lists know when they are stale
	statusCache       *signedStatusList
	grantExpiry       map[string]int64 // grant -> exp, for pruning
	legacySecret      []byte           // verifies pre-EdDSA workstation credentials only
	internalKey       []byte           // keys everything that is not a signed token
	noLegacy          bool             // separate keys: the shared secret signs nothing
	issuer            string
	defaultAudience   string
	statusIdx         map[string]int // grant -> status list index
	nextStatusIdx     int
	defaultTTL        time.Duration
	mu                sync.Mutex
	consumedGrants    map[string]*grantUsage
	revokedGrants     map[string]string   // grantID -> reason
	grantChildren     map[string][]string // parentGrantID -> []childGrantID
	grantParent       map[string]string   // childGrantID -> parentGrantID
	grantRoot         map[string]string   // childGrantID -> rootGrantID
	grantInstance     map[string]string   // grantID -> agent instance that holds it
	workstationGrants map[string]string   // app/instance -> current login grant
	proofs            *replayCache
	shared            *sharedState // nil unless several nodes share one database
	svid              *svid.Issuer // JWT-SVIDs; nil only if its keys could not be derived
	prevGrantJWKs     []jose.JWK   // verification-only keys from BAP_PREVIOUS_SECRET_KEY during rotation
	verified          verifiedSignatures
	cloudSeed         []byte // seeds the ADR-018 cloud token key, which signs nothing else
}

// CloudKeySeed seeds the key of the cloud token issuer.
func (tm *TokenMinter) CloudKeySeed() []byte { return tm.cloudSeed }

// SVID returns the issuer of JWT-SVIDs, or nil when its keys could not be derived.
func (tm *TokenMinter) SVID() *svid.Issuer { return tm.svid }

// NewTokenMinter derives every key from one secret.
func NewTokenMinter(secretKey string, defaultTTL time.Duration) *TokenMinter {
	return NewTokenMinterWithKeys(secretKey, Keys{Grant: secretKey, Workstation: secretKey, SVID: secretKey, Internal: secretKey}, defaultTTL)
}

// DefaultTTL is how long a grant lasts when nothing asks for less.
func (tm *TokenMinter) DefaultTTL() time.Duration { return tm.defaultTTL }

// AddPreviousKeys keeps grants and SVIDs signed with earlier separate keys verifiable. Call it after
// SetGrantSignature: which grant key is kept depends on the algorithm.
func (tm *TokenMinter) AddPreviousKeys(keys Keys) {
	tm.addPreviousGrantKey(keys.PreviousGrant)
	tm.addPreviousSVIDKey(keys.PreviousSVID)
}

// NewTokenMinterWithKeys derives each purpose from its own secret. secretKey still names the
// database's authority, so an existing database stays usable when the keys are set apart.
func NewTokenMinterWithKeys(secretKey string, keys Keys, defaultTTL time.Duration) *TokenMinter {
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	issuerKey := ed25519.NewKeyFromSeed(issuerSeed(keys.Grant))
	publicJWK, err := jose.PublicJWK(issuerKey.Public())
	if err != nil {
		panic("cannot derive grant issuer key: " + err.Error())
	}
	tm := &TokenMinter{
		issuerKey:    issuerKey,
		publicJWK:    publicJWK,
		legacySecret: []byte(secretKey),
		internalKey:  []byte(keys.Internal),
		// Credentials from before EdDSA were signed with the shared secret itself.
		noLegacy:          keys.Workstation != secretKey,
		issuer:            "http://localhost:8080",
		defaultAudience:   DefaultGrantAudience,
		statusIdx:         make(map[string]int),
		grantExpiry:       make(map[string]int64),
		defaultTTL:        defaultTTL,
		consumedGrants:    make(map[string]*grantUsage),
		revokedGrants:     make(map[string]string),
		grantChildren:     make(map[string][]string),
		grantParent:       make(map[string]string),
		grantRoot:         make(map[string]string),
		grantInstance:     make(map[string]string),
		workstationGrants: make(map[string]string),
		proofs:            newReplayCache(proofRetention, proofCacheLimit),
	}
	// A build without ML-DSA (Go FIPS module v1.0.0) still runs with EdDSA.
	if tm.workstationKey, tm.workstationJWK, err = workstationIssuer(keys.Workstation); err != nil {
		log.Printf("[bapcontrolplane] ML-DSA-65 is unavailable: %v", err)
	} else if tm.grantKeyPQ, tm.grantJWKPQ, err = grantIssuerPQ(keys.Grant); err != nil {
		log.Printf("[bapcontrolplane] ML-DSA-65 grant key is unavailable: %v", err)
	}
	if tm.svid, err = svid.NewIssuer(keys.SVID); err != nil {
		log.Printf("[bapcontrolplane] JWT-SVIDs are unavailable: %v", err)
	}
	cloud := hmac.New(sha256.New, []byte(keys.SVID))
	cloud.Write([]byte("bap.cloud.es256.v1"))
	tm.cloudSeed = cloud.Sum(nil)
	epoch := make([]byte, 16)
	if _, err := rand.Read(epoch); err != nil {
		panic("cannot initialize authority epoch")
	}
	tm.authorityEpoch = hex.EncodeToString(epoch)
	go tm.cleanupLoop()
	return tm
}

func (tm *TokenMinter) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		tm.mu.Lock()
		now := time.Now()
		for id, usage := range tm.consumedGrants {
			if now.Sub(usage.consumedAt) > 2*tm.defaultTTL {
				delete(tm.consumedGrants, id)
			}
		}
		tm.pruneExpiredLocked(now)
		tm.mu.Unlock()
	}
}

// pruneExpiredLocked forgets grants that have expired: an expired token is refused on its own, so
// its status entry, revocation and lineage are no longer needed. A child never outlives its parent,
// so dropping a parent's revocation cannot revive a child. The caller holds tm.mu.
func (tm *TokenMinter) pruneExpiredLocked(now time.Time) {
	// The margin allows for clocks that differ between this process and a gateway.
	cutoff := now.Add(-5 * time.Minute).Unix()
	for id, exp := range tm.grantExpiry {
		if exp >= cutoff {
			continue
		}
		delete(tm.grantExpiry, id)
		delete(tm.statusIdx, id)
		delete(tm.revokedGrants, id)
		delete(tm.grantChildren, id)
		delete(tm.grantParent, id)
		delete(tm.grantRoot, id)
		delete(tm.grantInstance, id)
	}
}

type GrantClaims struct {
	// Containment is decided by the control plane at issue. It is always published, as none unless
	// an attestation was verified.
	Containment    types.Containment       `json:"containment"`
	TokenUse       string                  `json:"token_use,omitempty"`
	AuthorityEpoch string                  `json:"authority_epoch,omitempty"`
	AgentID        string                  `json:"agent_id,omitempty"`
	GrantID        string                  `json:"jti"`
	TaskID         string                  `json:"bap_task_id,omitempty"`
	Sub            string                  `json:"sub"`
	AppID          string                  `json:"app_id"`
	InstanceID     string                  `json:"instance_id,omitempty"`
	SPIFFEID       string                  `json:"spiffe_id,omitempty"`
	AgentName      string                  `json:"agent_name"`
	EnvProfile     string                  `json:"env_profile"`
	BinaryHash     string                  `json:"binary_hash"`
	CnfJKT         string                  `json:"cnf_jkt,omitempty"` // RFC 9449 key the presenter must prove
	SessionID      string                  `json:"session_id,omitempty"`
	Action         string                  `json:"action,omitempty"`
	Resource       string                  `json:"resource,omitempty"`
	Constraints    *types.GrantConstraints `json:"constraints,omitempty"`
	PolicyVersion  string                  `json:"policy_version,omitempty"`
	Scopes         []string                `json:"scopes"`
	UserEmail      string                  `json:"user_email,omitempty"`
	Department     string                  `json:"department,omitempty"`
	Groups         []string                `json:"groups,omitempty"`
	AuthMode       string                  `json:"auth_mode,omitempty"`
	IdPProvider    string                  `json:"idp_provider,omitempty"`
	// Delegation Lineage & Attenuation (BAP-532)
	ParentGrantID   string   `json:"parent_grant_id,omitempty"`
	ParentSessionID string   `json:"parent_session_id,omitempty"`
	RootGrantID     string   `json:"root_grant_id,omitempty"`
	RootAgentID     string   `json:"root_agent_id,omitempty"`
	ParentAgentID   string   `json:"parent_agent_id,omitempty"`
	Lineage         []string `json:"lineage,omitempty"`
	LineageTree     string   `json:"lineage_tree,omitempty"`
	Caveats         []string `json:"caveats,omitempty"`
	Depth           int      `json:"depth,omitempty"`

	// Instance identifies the running agent instance the grant was issued to. Assurance is what the
	// control plane will vouch for about that instance. A grant with neither is a host-level grant.
	Instance       string `json:"instance,omitempty"`
	ParentInstance string `json:"parent_instance,omitempty"`
	Assurance      string `json:"assurance,omitempty"`
	IdentityTier   string `json:"identity_tier,omitempty"`

	// ResourceLimits are the registration's resource restrictions. They bind this grant and its
	// children even when the scopes asked for leave them out.
	ResourceLimits []string `json:"resource_limits,omitempty"`

	// UseBudgets holds each ancestor's use limit. A use of this grant also counts against them.
	UseBudgets []UseBudget `json:"use_budgets,omitempty"`
	Iss        string      `json:"iss"`
	Aud        string      `json:"aud"`
	Iat        int64       `json:"iat"`
	Exp        int64       `json:"exp"`

	// StatusIdx and StatusURI locate the grant in a Token Status List.
	StatusIdx int    `json:"-"`
	StatusURI string `json:"-"`
	// Legacy marks a pre-EdDSA workstation credential.
	Legacy bool `json:"-"`
}

// Mint maintains backward compatibility with legacy calls.
// When called without requested scopes, mints a persistent 1-year workstation session token.
func (tm *TokenMinter) Mint(agent *types.RegisteredAgent, candidateHash string, requestedScopes []string) (string, time.Time, error) {
	if len(requestedScopes) == 0 {
		return tm.MintWorkstationSession(agent, candidateHash)
	}
	token, exp, _, err := tm.MintWithDetails(agent, candidateHash, requestedScopes, "", "", "", nil, "")
	return token, exp, err
}

// MintWorkstationSession mints a persistent workstation enrollment token for developer machines.
// Valid for 1 year (or until explicitly revoked via 'bap logout' or dashboard revocation).
func (tm *TokenMinter) MintWorkstationSession(agent *types.RegisteredAgent, candidateHash string) (string, time.Time, error) {
	now := time.Now()
	expiresAt := now.Add(365 * 24 * time.Hour)
	token, exp, grantID, err := tm.mintWithCustomTTL(agent, candidateHash, agent.PermittedScopes, "", "", "", nil, "", expiresAt, "workstation", "")
	if err == nil && agent.InstanceID != "" {
		tm.mu.Lock()
		key := agent.AppID + "\x00" + agent.InstanceID
		if prior := tm.workstationGrants[key]; prior != "" {
			tm.revokeGrantLocked(prior, "Superseded by workstation login")
		}
		tm.workstationGrants[key] = grantID
		tm.mu.Unlock()
	}
	return token, exp, err
}

// MintWithDetails mints a full BAP-407 Bounded Grant containing explicit session, action, resource, constraints, and policy version.
func (tm *TokenMinter) MintWithDetails(
	agent *types.RegisteredAgent,
	candidateHash string,
	requestedScopes []string,
	sessionID string,
	action string,
	resource string,
	constraints *types.GrantConstraints,
	policyVersion string,
) (string, time.Time, string, error) {
	return tm.MintGrant(agent, candidateHash, requestedScopes, sessionID, action, resource, constraints, policyVersion, "")
}

// MintGrant mints a grant for one audience (RFC 8707). An empty audience
// means the default grant audience.
func (tm *TokenMinter) MintGrant(
	agent *types.RegisteredAgent,
	candidateHash string,
	requestedScopes []string,
	sessionID string,
	action string,
	resource string,
	constraints *types.GrantConstraints,
	policyVersion string,
	audience string,
	mods ...ClaimMod,
) (string, time.Time, string, error) {
	expiresAt := time.Now().Add(tm.defaultTTL)
	return tm.mintWithCustomTTL(agent, candidateHash, requestedScopes, sessionID, action, resource, constraints, policyVersion, expiresAt, "grant", audience, mods...)
}

// ClaimMod adjusts a grant's claims after the standard ones are set and before it is signed.
type ClaimMod func(*GrantClaims)

// Workload is who a resource is dealing with: the agent instance, or the registered agent when the
// grant has no instance.
func (c *GrantClaims) Workload() string {
	if c.Instance != "" {
		return c.Instance
	}
	return c.Sub
}

// NotAfter ends a grant no later than t. The zero time changes nothing.
func NotAfter(t time.Time) ClaimMod {
	return func(c *GrantClaims) {
		if !t.IsZero() && t.Unix() < c.Exp {
			c.Exp = t.Unix()
		}
	}
}

// ForTask names the declared task a grant was issued under.
func ForTask(taskID string) ClaimMod {
	return func(c *GrantClaims) { c.TaskID = taskID }
}

// ForInstance binds a grant to an agent instance. The instance's key, not the host's, is the one
// the presenter must prove (the caller passes an agent copy carrying that key).
func ForInstance(instanceSPIFFE, parentInstanceSPIFFE, assurance string, tier ...string) ClaimMod {
	return func(c *GrantClaims) {
		c.Instance, c.ParentInstance, c.Assurance = instanceSPIFFE, parentInstanceSPIFFE, assurance
		c.IdentityTier = strings.Join(tier, "")
	}
}

func (tm *TokenMinter) mintWithCustomTTL(
	agent *types.RegisteredAgent,
	candidateHash string,
	requestedScopes []string,
	sessionID string,
	action string,
	resource string,
	constraints *types.GrantConstraints,
	policyVersion string,
	expiresAt time.Time,
	tokenUse string,
	audience string,
	mods ...ClaimMod,
) (string, time.Time, string, error) {
	if agent.RecoveryOnly {
		return "", time.Time{}, "", fmt.Errorf("recovered reporting identity must re-enroll before receiving authority")
	}
	// The caller chooses action and resource, and consumption trusts them over
	// scopes, so an unbounded value needs an unbounded registration.
	if err := checkBoundedTarget(agent.PermittedScopes, action, resource); err != nil {
		return "", time.Time{}, "", err
	}
	now := time.Now()

	scopes := agent.PermittedScopes
	if len(scopes) == 0 && tokenUse != "workstation" {
		return "", time.Time{}, "", fmt.Errorf("no scopes assigned to this workstation")
	}
	registered := scopes
	if len(requestedScopes) > 0 {
		for _, requested := range requestedScopes {
			allowed := false
			for _, permitted := range scopes {
				if permitted == requested || permitted == "*" || (strings.HasSuffix(permitted, "*") && strings.HasPrefix(requested, strings.TrimSuffix(permitted, "*"))) {
					allowed = true
					break
				}
			}
			if !allowed {
				return "", time.Time{}, "", fmt.Errorf("requested scope %q is not permitted", requested)
			}
		}
		scopes = requestedScopes
	}
	// Checked against the registration, not the requested scopes: the caller chooses those and could
	// ask for any of the registered ones.
	if err := checkActionPermitted(registered, action); err != nil {
		return "", time.Time{}, "", err
	}
	// Resources too: asking for fewer scopes must not drop the registration's resource limits.
	if err := checkResourcePermitted(registered, resource); err != nil {
		return "", time.Time{}, "", err
	}

	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", time.Time{}, "", fmt.Errorf("failed to generate random token id: %w", err)
	}
	grantID := fmt.Sprintf("grant-%x", idBytes)

	sub := agent.AgentID
	if agent.SPIFFEID != "" {
		sub = agent.SPIFFEID
	}

	userEmail := agent.UserEmail
	if userEmail == "" {
		userEmail = agent.OwnerEmail
	}

	claims := GrantClaims{
		TokenUse:       tokenUse,
		AuthorityEpoch: tm.authorityEpoch,
		AgentID:        agent.AgentID,
		GrantID:        grantID,
		Sub:            sub,
		AppID:          agent.AppID,
		InstanceID:     agent.InstanceID,
		SPIFFEID:       agent.SPIFFEID,
		AgentName:      agent.AgentName,
		EnvProfile:     string(agent.EnvProfile),
		BinaryHash:     candidateHash,
		CnfJKT:         PresenterJKT(agent.PublicKey),
		SessionID:      sessionID,
		Action:         action,
		Resource:       resource,
		Constraints:    constraints,
		PolicyVersion:  policyVersion,
		Scopes:         scopes,
		ResourceLimits: resourceLimits(registered),
		UserEmail:      userEmail,
		Department:     agent.Department,
		Groups:         agent.Groups,
		AuthMode:       agent.AuthMode,
		IdPProvider:    agent.IdPProvider,
		Iss:            tm.Issuer(),
		Aud:            audience,
		Iat:            now.Unix(),
		Exp:            expiresAt.Unix(),
	}
	for _, mod := range mods {
		mod(&claims)
	}
	// A mod may bring the expiry forward; report the one the token carries.
	if claims.Exp < expiresAt.Unix() {
		expiresAt = time.Unix(claims.Exp, 0)
	}
	if tokenUse == "workstation" {
		// Enrollment authenticates the agent to this control plane only.
		claims.Aud = claims.Iss
	} else if claims.Aud == "" {
		claims.Aud = tm.DefaultAudience()
	}
	jwtToken, err := tm.sign(&claims)
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("failed to sign token: %w", err)
	}
	return jwtToken, expiresAt, grantID, nil
}

// Verify verifies the cryptographic signature (BAP-408) and expiration of the token.
func (tm *TokenMinter) Verify(tokenStr string) (*GrantClaims, error) {
	parsed, err := tm.parse(tokenStr)
	if err != nil {
		return nil, err
	}
	claims := *parsed

	if claims.Exp > 0 && time.Now().Unix() >= claims.Exp {
		return nil, fmt.Errorf("token has expired")
	}
	if !IsWorkstationCredential(&claims) && claims.AuthorityEpoch != tm.authorityEpoch {
		return nil, fmt.Errorf("execution authority belongs to a previous control-plane instance; acquire a new grant")
	}

	// Check if this grant or its parent/root has been revoked (BAP-532)
	if isRevoked, reason := tm.IsGrantRevoked(claims.GrantID); isRevoked {
		return nil, fmt.Errorf("grant %s is revoked: %s", claims.GrantID, reason)
	}
	if claims.ParentGrantID != "" {
		if isRevoked, reason := tm.IsGrantRevoked(claims.ParentGrantID); isRevoked {
			return nil, fmt.Errorf("parent grant %s is revoked: %s", claims.ParentGrantID, reason)
		}
	}
	if claims.RootGrantID != "" {
		if isRevoked, reason := tm.IsGrantRevoked(claims.RootGrantID); isRevoked {
			return nil, fmt.Errorf("root grant %s is revoked: %s", claims.RootGrantID, reason)
		}
	}

	return &claims, nil
}

// Consume consumes a grant against a requested resource (backward-compatible).
func (tm *TokenMinter) Consume(tokenStr, resource string) (*GrantClaims, error) {
	return tm.ConsumeWithDetails(tokenStr, "", resource, "")
}

// ConsumeWithDetails validates grant integrity, matches against operation attributes (BAP-412),
// and atomically burns the grant according to stateful constraints (BAP-417).
func (tm *TokenMinter) ConsumeWithDetails(tokenStr, action, resource, sessionID string) (*GrantClaims, error) {
	claims, err := tm.Verify(tokenStr)
	if err != nil {
		return nil, err
	}
	if IsWorkstationCredential(claims) {
		return nil, fmt.Errorf("workstation identity is not an execution grant")
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()

	// 1. Stateful Grant Consumption (BAP-417)
	budgets := claims.useBudgets()
	if spent, found := tm.spentBudgetLocked(budgets); found {
		return nil, fmt.Errorf("grant %s has exceeded maximum allowed uses (max: %d; replay blocked)", spent.GrantID, spent.MaxUses)
	}

	// 2. Session ID validation (BAP-403 & BAP-412)
	if claims.SessionID != "" && sessionID != "" {
		if !strings.EqualFold(claims.SessionID, sessionID) {
			return nil, fmt.Errorf("session mismatch: grant bound to session %q, but caller presented session %q", claims.SessionID, sessionID)
		}
	}

	// 3. Action validation (BAP-411 & BAP-412)
	if action != "" {
		if claims.Action != "" {
			if claims.Action != "*" && !strings.EqualFold(claims.Action, action) {
				return nil, fmt.Errorf("action mismatch: grant authorized action %q, attempted operation is %q", claims.Action, action)
			}
		} else {
			// Check against granted scopes
			if len(claims.Scopes) > 0 && !scopesCoverAction(claims.Scopes, action) {
				return nil, fmt.Errorf("grant scope does not authorize requested action %q", action)
			}
		}
	}

	// 4. Resource validation (BAP-412)
	if resource != "" {
		if claims.Resource != "" {
			if !resourceWithin(claims.Resource, resource) {
				return nil, fmt.Errorf("resource mismatch: grant authorized resource %q, requested resource is %q", claims.Resource, resource)
			}
		} else {
			if err := checkWithinLimits(claims.ResourceLimits, resource); err != nil {
				return nil, err
			}
			// Check against granted scopes
			matched := false
			for _, s := range claims.Scopes {
				if s == "*" || strings.EqualFold(s, resource) {
					matched = true
					break
				}
				if strings.HasSuffix(s, "*") && strings.HasPrefix(resource, strings.TrimSuffix(s, "*")) {
					matched = true
					break
				}
				if (s == "api:read" || s == "api:write") && (strings.HasPrefix(resource, "/api/") || strings.EqualFold(s, resource)) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("grant scope does not authorize requested resource %q", resource)
			}
		}
	}

	// 5. Atomic state recording
	for _, budget := range budgets {
		tm.touchLocked(budget.GrantID)
		if usage := tm.consumedGrants[budget.GrantID]; usage != nil {
			usage.usesCount++
		} else {
			tm.consumedGrants[budget.GrantID] = &grantUsage{consumedAt: time.Now(), usesCount: 1}
		}
	}

	return claims, nil
}

// RevokeGrant atomically revokes a grant and all descendant child grants across the fleet (BAP-532).
func (tm *TokenMinter) RevokeGrant(grantID, reason string) []string {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	return tm.revokeGrantLocked(grantID, reason)
}

func (tm *TokenMinter) revokeGrantLocked(grantID, reason string) []string {
	if grantID == "" {
		return nil
	}
	var revoked []string
	if _, already := tm.revokedGrants[grantID]; !already {
		tm.revokedGrants[grantID] = reason
		tm.revocations++
		revoked = append(revoked, grantID)
	}

	// Recursively revoke all children
	if children, exists := tm.grantChildren[grantID]; exists {
		for _, childID := range children {
			childRevoked := tm.revokeGrantLocked(childID, fmt.Sprintf("cascading revocation from parent grant %s: %s", grantID, reason))
			revoked = append(revoked, childRevoked...)
		}
	}
	return revoked
}

// IsGrantRevoked checks if a grant, or any ancestor in its delegation lineage, has been revoked.
func (tm *TokenMinter) IsGrantRevoked(grantID string) (bool, string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if reason, ok := tm.revokedGrants[grantID]; ok {
		return true, reason
	}
	if parentID, ok := tm.grantParent[grantID]; ok && parentID != "" {
		if reason, ok := tm.revokedGrants[parentID]; ok {
			return true, fmt.Sprintf("parent grant %s revoked: %s", parentID, reason)
		}
	}
	if rootID, ok := tm.grantRoot[grantID]; ok && rootID != "" {
		if reason, ok := tm.revokedGrants[rootID]; ok {
			return true, fmt.Sprintf("root grant %s revoked: %s", rootID, reason)
		}
	}
	return false, ""
}

// ListRevokedGrants returns all currently revoked grant IDs.
func (tm *TokenMinter) ListRevokedGrants() map[string]string {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	res := make(map[string]string, len(tm.revokedGrants))
	for k, v := range tm.revokedGrants {
		res[k] = v
	}
	return res
}

// VerifyAttenuation strictly verifies that child authority is a mathematical subset of parent authority (BAP-532).
// Monotonic attenuation rule: child scopes, resource, and action can only narrow or match parent, never broaden.
func VerifyAttenuation(parentScopes, childScopes []string, parentResource, childResource, parentAction, childAction string) error {
	// 1. Scopes Attenuation: every child scope MUST be permitted by parent scopes
	if len(parentScopes) > 0 {
		if len(childScopes) == 0 {
			return fmt.Errorf("PrivilegeEscalationBlocked: child subagent requested empty scopes while parent has bounded scopes")
		}
		for _, cs := range childScopes {
			allowed := false
			for _, ps := range parentScopes {
				if ps == "*" {
					allowed = true
					break
				}
				if ps == cs {
					allowed = true
					break
				}
				// Wildcard prefix matching: e.g. parent "fs:*" covers child "fs:read"
				if strings.HasSuffix(ps, "*") && strings.HasPrefix(cs, strings.TrimSuffix(ps, "*")) {
					allowed = true
					break
				}
				if ps == "admin:all" {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("PrivilegeEscalationBlocked: child subagent requested scope %q which is outside parent boundary %v", cs, parentScopes)
			}
		}
	}

	// 2. Resource Attenuation: child cannot broaden parent's resource
	if parentResource != "" && parentResource != "*" {
		if childResource == "" || childResource == "*" {
			return fmt.Errorf("PrivilegeEscalationBlocked: child subagent cannot broaden resource from %q to wildcard or empty", parentResource)
		}
		if !resourceWithin(parentResource, childResource) {
			return fmt.Errorf("PrivilegeEscalationBlocked: child subagent resource %q exceeds parent resource boundary %q", childResource, parentResource)
		}
	}

	// 3. Action Attenuation: child cannot broaden parent's action
	if parentAction != "" && parentAction != "*" {
		if childAction == "" || childAction == "*" {
			return fmt.Errorf("PrivilegeEscalationBlocked: child subagent cannot broaden action from %q to wildcard", parentAction)
		}
		if !strings.EqualFold(parentAction, childAction) {
			return fmt.Errorf("PrivilegeEscalationBlocked: child subagent action %q exceeds parent action %q", childAction, parentAction)
		}
	}

	return nil
}

// DelegateOption adjusts how a child grant is issued.
type DelegateOption func(*delegateOptions)

type delegateOptions struct {
	childJKT                        string
	instance, parentInst, assurance string
	tier                            string
	notAfter                        time.Time
}

// WithChildInstance makes the child grant belong to a registered agent instance. The caller must
// already have checked that the instance is active, is a child of the parent's instance and holds the key.
func WithChildInstance(id, parent, assurance string, tier ...string) DelegateOption {
	return func(o *delegateOptions) {
		o.instance, o.parentInst, o.assurance, o.tier = id, parent, assurance, strings.Join(tier, "")
	}
}

// WithNotAfter ends the child grant no later than t. The zero time changes nothing.
func WithNotAfter(t time.Time) DelegateOption {
	return func(o *delegateOptions) { o.notAfter = t }
}

// WithChildKey binds the child grant to the RFC 7638 thumbprint of the child's own key. The caller
// must already have verified that the child holds that key.
func WithChildKey(jkt string) DelegateOption {
	return func(o *delegateOptions) { o.childJKT = jkt }
}

// childKeyBinding picks the key a child grant is bound to: the child's proven key, else the key the
// child agent enrolled, else its parent's. A child of a key-bound grant is never an unbound bearer
// token, because a stolen bearer child would outlive the proof of possession its parent requires.
func childKeyBinding(proven, enrolledPublicKey, parent string) string {
	if proven != "" {
		return proven
	}
	if jkt := PresenterJKT(enrolledPublicKey); jkt != "" {
		return jkt
	}
	return parent
}

// DelegateAttenuatedChild mints an attenuated child grant (macaroon / caveat-chained JWT-SVID)
// cryptographically derived from a valid parent grant (BAP-532).
func (tm *TokenMinter) DelegateAttenuatedChild(
	parentToken string,
	childAgent *types.RegisteredAgent,
	requestedScopes []string,
	sessionID string,
	action string,
	resource string,
	constraints *types.GrantConstraints,
	ttlMins int,
	opts ...DelegateOption,
) (string, time.Time, string, *GrantClaims, error) {
	var options delegateOptions
	for _, opt := range opts {
		opt(&options)
	}
	parentClaims, err := tm.Verify(parentToken)
	if err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("invalid parent grant token: %w", err)
	}

	// Verify parent grant is not revoked
	if isRevoked, reason := tm.IsGrantRevoked(parentClaims.GrantID); isRevoked {
		return "", time.Time{}, "", nil, fmt.Errorf("parent grant %s is revoked: %s", parentClaims.GrantID, reason)
	}

	if IsWorkstationCredential(parentClaims) {
		return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: workstation identity is not a delegable grant")
	}

	// A child of a spent grant could never be used, so it is not issued.
	parentBudgets := parentClaims.useBudgets()
	tm.mu.Lock()
	spent, found := tm.spentBudgetLocked(parentBudgets)
	tm.mu.Unlock()
	if found {
		return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: grant %s has no uses left to delegate", spent.GrantID)
	}

	// Monotonic Attenuation check
	childScopes := requestedScopes
	if len(childScopes) == 0 {
		childScopes = parentClaims.Scopes
	}
	childResource := resource
	if childResource == "" {
		childResource = parentClaims.Resource
	}
	childAction := action
	if childAction == "" {
		childAction = parentClaims.Action
	}

	if err := VerifyAttenuation(parentClaims.Scopes, childScopes, parentClaims.Resource, childResource, parentClaims.Action, childAction); err != nil {
		return "", time.Time{}, "", nil, err
	}
	// A child may inherit what the parent already holds, but a parent without an
	// action or resource cannot hand out an unbounded one.
	newAction, newResource := childAction, childResource
	if newAction == parentClaims.Action {
		newAction = ""
	}
	if newResource == parentClaims.Resource {
		newResource = ""
	}
	if err := checkBoundedTarget(parentClaims.Scopes, newAction, newResource); err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: %w", err)
	}
	// An action the parent does not itself name must be within the scopes the child receives.
	if err := checkActionPermitted(childScopes, newAction); err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: %w", err)
	}
	if err := checkWithinLimits(parentClaims.ResourceLimits, childResource); err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: %w", err)
	}
	if isCredentialResource(newResource) {
		held := append(append([]string{}, childScopes...), parentClaims.ResourceLimits...)
		if err := checkResourcePermitted(held, newResource); err != nil {
			return "", time.Time{}, "", nil, fmt.Errorf("PrivilegeEscalationBlocked: %w", err)
		}
	}
	constraints, err = attenuateConstraints(parentClaims.Constraints, constraints)
	if err != nil {
		return "", time.Time{}, "", nil, err
	}

	// Calculate expiration: child cannot exceed parent TTL
	now := time.Now().UTC()
	childTTL := tm.defaultTTL
	if ttlMins > 0 {
		childTTL = time.Duration(ttlMins) * time.Minute
	}
	expiresAt := now.Add(childTTL)
	parentExp := time.Unix(parentClaims.Exp, 0).UTC()
	if expiresAt.After(parentExp) {
		expiresAt = parentExp
	}
	if !options.notAfter.IsZero() && options.notAfter.Before(expiresAt) {
		expiresAt = options.notAfter
	}

	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("failed to generate random token id: %w", err)
	}
	childGrantID := fmt.Sprintf("grant-child-%x", idBytes)

	rootGrantID := parentClaims.RootGrantID
	if rootGrantID == "" {
		rootGrantID = parentClaims.GrantID
	}
	rootAgentID := parentClaims.RootAgentID
	if rootAgentID == "" {
		rootAgentID = parentClaims.Sub
	}

	lineage := make([]string, 0, len(parentClaims.Lineage)+2)
	if len(parentClaims.Lineage) == 0 {
		lineage = append(lineage, rootAgentID)
	} else {
		lineage = append(lineage, parentClaims.Lineage...)
	}
	childAgentID := childAgent.AgentID
	if childAgentID == "" {
		childAgentID = childAgent.AgentName
	}
	if childAgentID == "" {
		childAgentID = "subagent"
	}
	lineage = append(lineage, childAgentID)
	lineageTree := strings.Join(lineage, " -> ")

	// Macaroon caveat attenuation chaining
	caveats := make([]string, 0, len(parentClaims.Caveats)+2)
	caveats = append(caveats, parentClaims.Caveats...)
	caveat := fmt.Sprintf("attenuated:depth=%d;scopes=%s", parentClaims.Depth+1, strings.Join(childScopes, ","))
	caveats = append(caveats, caveat)

	sub := childAgent.AgentID
	if childAgent.SPIFFEID != "" {
		sub = childAgent.SPIFFEID
	}
	if sub == "" {
		sub = childAgentID
	}

	claims := GrantClaims{
		GrantID:  childGrantID,
		TaskID:   parentClaims.TaskID,
		TokenUse: "grant", AuthorityEpoch: tm.authorityEpoch,
		Sub:             sub,
		AppID:           childAgent.AppID,
		InstanceID:      childAgent.InstanceID,
		SPIFFEID:        childAgent.SPIFFEID,
		AgentName:       childAgent.AgentName,
		EnvProfile:      string(childAgent.EnvProfile),
		BinaryHash:      childAgent.EnrolledBinaryHash,
		CnfJKT:          childKeyBinding(options.childJKT, childAgent.PublicKey, parentClaims.CnfJKT),
		SessionID:       sessionID,
		Action:          childAction,
		Resource:        childResource,
		Constraints:     constraints,
		PolicyVersion:   parentClaims.PolicyVersion,
		Scopes:          childScopes,
		ResourceLimits:  parentClaims.ResourceLimits,
		UserEmail:       parentClaims.UserEmail,
		Department:      parentClaims.Department,
		Groups:          parentClaims.Groups,
		AuthMode:        parentClaims.AuthMode,
		IdPProvider:     parentClaims.IdPProvider,
		ParentGrantID:   parentClaims.GrantID,
		ParentSessionID: parentClaims.SessionID,
		RootGrantID:     rootGrantID,
		RootAgentID:     rootAgentID,
		ParentAgentID:   parentClaims.Sub,
		Lineage:         lineage,
		LineageTree:     lineageTree,
		Caveats:         caveats,
		Depth:           parentClaims.Depth + 1,
		UseBudgets:      parentBudgets,
		Instance:        options.instance,
		ParentInstance:  options.parentInst,
		Assurance:       options.assurance,
		IdentityTier:    options.tier,
		Iss:             tm.Issuer(),
		Aud:             parentClaims.Aud, // a child is never valid at a resource its parent was not
		Iat:             now.Unix(),
		Exp:             expiresAt.Unix(),
	}
	jwtToken, err := tm.sign(&claims)
	if err != nil {
		return "", time.Time{}, "", nil, fmt.Errorf("failed to sign token: %w", err)
	}

	// Track hierarchy in minter
	tm.mu.Lock()
	tm.grantChildren[parentClaims.GrantID] = append(tm.grantChildren[parentClaims.GrantID], childGrantID)
	tm.grantParent[childGrantID] = parentClaims.GrantID
	tm.grantRoot[childGrantID] = rootGrantID
	tm.touchLocked(childGrantID)
	tm.mu.Unlock()

	return jwtToken, expiresAt, childGrantID, &claims, nil
}
