package jose

import "encoding/json"

// The wire format of a BAP grant: an OAuth 2.0 access token in the JWT
// profile of RFC 9068, sender-constrained with DPoP (RFC 9449), carrying its
// fine-grained authorization in RFC 9396 authorization_details.
//
// Everything BAP-specific is either one registered authorization_details type
// (OperationDetailType) or one collision-resistant private claim (BAPClaim,
// RFC 7519 section 4.2). A generic RFC 9068 resource server can ignore both
// and still enforce iss, aud, exp, scope and cnf.

// OperationDetailType is the RFC 9396 authorization_details type of a BAP
// operation grant.
const OperationDetailType = "urn:bap:operation:v1"

// BAPClaim is the name of the private claim that carries BAP context that has
// no registered claim.
const BAPClaim = "urn:bap:claims"

// Actor is the RFC 8693 "act" claim: who is acting for the subject. Nested
// actors record the delegation chain, most recent first.
type Actor struct {
	Sub string `json:"sub"`
	Act *Actor `json:"act,omitempty"`
}

// Confirmation is the RFC 7800 "cnf" claim. JKT is the RFC 9449 thumbprint
// of the key the presenter must prove possession of.
type Confirmation struct {
	JKT string `json:"jkt"`
}

// StatusRef points at the token's entry in a Token Status List.
type StatusRef struct {
	StatusList StatusListRef `json:"status_list"`
}

// StatusListRef is the status_list member of a status claim.
type StatusListRef struct {
	Idx int    `json:"idx"`
	URI string `json:"uri"`
}

// UseBudget is a use limit one use of this grant counts against: its own or
// an ancestor's (identified by jti).
type UseBudget struct {
	GrantID string `json:"jti"`
	MaxUses int    `json:"max_uses"`
}

// Limits are the numeric limits of an operation grant.
type Limits struct {
	MaxUses   int `json:"max_uses,omitempty"`
	MaxAmount int `json:"max_amount,omitempty"`
}

// OperationDetail is one RFC 9396 authorization_details entry of type
// OperationDetailType. Actions, Locations and Identifier are the common
// RFC 9396 fields; the rest are specific to this type.
type OperationDetail struct {
	Type       string   `json:"type"`
	Locations  []string `json:"locations,omitempty"`  // resource servers (the token's aud)
	Actions    []string `json:"actions,omitempty"`    // e.g. financial.records.read, HTTP:POST
	Identifier string   `json:"identifier,omitempty"` // the resource, e.g. /api/v1/financial-records

	Limits         *Limits     `json:"limits,omitempty"`
	ResourceLimits []string    `json:"resource_limits,omitempty"`
	UseBudgets     []UseBudget `json:"use_budgets,omitempty"`
	PolicyVersion  string      `json:"policy_version,omitempty"`
	Caveats        []string    `json:"caveats,omitempty"`
}

// BAPContext is the private BAPClaim object.
type BAPContext struct {
	TaskID         string          `json:"task_id,omitempty"` // the declared task the grant was issued under
	TokenUse       string          `json:"token_use,omitempty"`
	AuthorityEpoch string          `json:"authority_epoch,omitempty"`
	AgentID        string          `json:"agent_id,omitempty"`
	AppID          string          `json:"app_id,omitempty"`
	InstanceID     string          `json:"instance_id,omitempty"`
	SPIFFEID       string          `json:"spiffe_id,omitempty"`
	AgentName      string          `json:"agent_name,omitempty"`
	EnvProfile     string          `json:"env_profile,omitempty"`
	BinaryHash     string          `json:"binary_hash,omitempty"`
	Containment    json.RawMessage `json:"containment,omitempty"`
	UserEmail      string          `json:"user_email,omitempty"`
	Department     string          `json:"department,omitempty"`
	Groups         []string        `json:"groups,omitempty"`
	AuthMode       string          `json:"auth_mode,omitempty"`
	IdPProvider    string          `json:"idp_provider,omitempty"`

	ParentGrantID   string   `json:"parent_grant_id,omitempty"`
	ParentSessionID string   `json:"parent_session_id,omitempty"`
	RootGrantID     string   `json:"root_grant_id,omitempty"`
	RootAgentID     string   `json:"root_agent_id,omitempty"`
	ParentAgentID   string   `json:"parent_agent_id,omitempty"`
	Lineage         []string `json:"lineage,omitempty"`
	LineageTree     string   `json:"lineage_tree,omitempty"`
	// Instance is the running agent instance this grant belongs to; Assurance is how the control plane
	// vouches for that instance (label, process, isolated, attested).
	Instance       string `json:"instance,omitempty"`
	ParentInstance string `json:"parent_instance,omitempty"`
	Host           string `json:"host,omitempty"` // the workstation an instance runs on
	Assurance      string `json:"assurance,omitempty"`
	Depth          int    `json:"depth,omitempty"`
	// IdentityTier is "enterprise" or "local"; none means local.
	IdentityTier string `json:"identity_tier,omitempty"`
}

// GrantToken is the claim set of a BAP access token.
type GrantToken struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	Iat      int64  `json:"iat"`
	Nbf      int64  `json:"nbf,omitempty"`
	Exp      int64  `json:"exp"`
	Jti      string `json:"jti"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Sid      string `json:"sid,omitempty"`

	Act                  *Actor            `json:"act,omitempty"`
	Cnf                  *Confirmation     `json:"cnf,omitempty"`
	AuthorizationDetails []OperationDetail `json:"authorization_details,omitempty"`
	Status               *StatusRef        `json:"status,omitempty"`
	BAP                  *BAPContext       `json:"urn:bap:claims,omitempty"`
}

// Operation returns the token's BAP operation detail, if any.
func (g *GrantToken) Operation() *OperationDetail {
	for i := range g.AuthorizationDetails {
		if g.AuthorizationDetails[i].Type == OperationDetailType {
			return &g.AuthorizationDetails[i]
		}
	}
	return nil
}

// Agent returns the acting agent: act.sub when the token is delegated,
// otherwise sub.
func (g *GrantToken) Agent() string {
	if g.Act != nil && g.Act.Sub != "" {
		return g.Act.Sub
	}
	return g.Sub
}
