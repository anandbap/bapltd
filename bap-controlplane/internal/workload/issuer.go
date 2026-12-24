// Package workload is the issuer of the managed enforcement path: per-instance
// identity (BAP-1502) and instance-bound grants for approved intent (BAP-1504,
// BAP-1505).
//
// The management methods (ApproveDefinition, EnrollHost, Delegate,
// SetResourcePolicy, Approve, EnrollResourceKey and the revocations) trust their
// caller. Whatever exposes them must authenticate it, as the control plane's
// /api/v1/managed routes do with the administrator token.
package workload

import (
	"crypto"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/authority"
	proto "bap-controlplane/pkg/workloadproto"
)

// ErrRefused means the issuer declined to act. The message names why.
var ErrRefused = errors.New("workload issuer: refused")

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Config configures an Issuer. The caller owns the database and the key; the
// database must be limited to one open connection.
type Config struct {
	ID            string
	Key           ed25519.PrivateKey
	DB            *sql.DB
	Now           func() time.Time
	ChallengeTTL  time.Duration // default 60s
	CredentialTTL time.Duration // default 5m
}

// Definition is an approved agent version and the most it may ever be granted.
type Definition struct {
	Name             string           `json:"name"`
	Version          string           `json:"version"`
	ExecutableHashes []string         `json:"executable_hashes"`
	ProfileDigests   []string         `json:"profile_digests"`
	ApprovedBy       string           `json:"approved_by"`
	Ceiling          []authority.Rule `json:"ceiling"`
}

// AuthorizeCall is a typed authorization request for one resource server.
type AuthorizeCall struct {
	Audience string            `json:"audience"`
	Request  authority.Request `json:"request"`
}

// AuthorizeResult carries the decision and, if allowed, the grant.
type AuthorizeResult struct {
	DecisionID string             `json:"decision_id"`
	Decision   authority.Decision `json:"decision"`
	Grant      string             `json:"grant,omitempty"`
}

// Issuer issues workload credentials and grants. State survives restarts.
type Issuer struct {
	config Config
	mu     sync.Mutex // serializes all state changes

	// rejections counts the rejection events of the current minute, under mu.
	rejectionsSince time.Time
	rejections      int
}

const schema = `
CREATE TABLE IF NOT EXISTS wl_definitions (name TEXT, version TEXT, body TEXT NOT NULL, active INTEGER NOT NULL, PRIMARY KEY (name, version));
CREATE TABLE IF NOT EXISTS wl_hosts (id TEXT PRIMARY KEY, public_key BLOB NOT NULL, active INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_challenges (nonce TEXT PRIMARY KEY, host_id TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_instances (id TEXT PRIMARY KEY, host_id TEXT NOT NULL, definition TEXT NOT NULL, version TEXT NOT NULL, thumbprint TEXT NOT NULL UNIQUE, active INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_delegations (instance_id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS wl_policies (audience TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS wl_nonces (instance_id TEXT, nonce TEXT, PRIMARY KEY (instance_id, nonce));
CREATE TABLE IF NOT EXISTS wl_decisions (id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, request TEXT NOT NULL, decision TEXT NOT NULL, policy_version TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_approvals (id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, scope_digest TEXT NOT NULL, approved_by TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_grants (id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, correlation_id TEXT NOT NULL, revoked INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wl_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS wl_resource_keys (observer TEXT PRIMARY KEY, public_key BLOB NOT NULL);
`

// maxRejectionsPerMinute bounds the events that callers who prove nothing can add.
const maxRejectionsPerMinute = 120

// New opens an issuer over its database.
func New(config Config) (*Issuer, error) {
	if config.ID == "" || len(config.Key) != ed25519.PrivateKeySize || config.DB == nil {
		return nil, errors.New("workload issuer needs an id, an Ed25519 key and a database")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.ChallengeTTL <= 0 {
		config.ChallengeTTL = time.Minute
	}
	if config.CredentialTTL <= 0 {
		config.CredentialTTL = 5 * time.Minute
	}
	if _, err := config.DB.Exec(schema); err != nil {
		return nil, err
	}
	return &Issuer{config: config}, nil
}

// PublicKey is the trust root verifiers pin.
func (i *Issuer) PublicKey() ed25519.PublicKey { return i.config.Key.Public().(ed25519.PublicKey) }

func (i *Issuer) now() time.Time { return i.config.Now().UTC() }

// change runs fn in one transaction.
func (i *Issuer) change(fn func(tx *sql.Tx) error) error {
	tx, err := i.config.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (i *Issuer) record(tx *sql.Tx, event proto.Event) error {
	event.ID, event.Observer, event.At = proto.NewID("evt"), "issuer:"+i.config.ID, i.now()
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO wl_events (body) VALUES (?)`, string(body))
	return err
}

// reject records why something was declined and returns that reason. If the
// record cannot be written both errors are returned. Past the limit for a
// minute, one record says that the rest are left out. The caller holds mu.
func (i *Issuer) reject(kind, instanceID string, cause error) error {
	if now := i.now(); now.Sub(i.rejectionsSince) >= time.Minute {
		i.rejectionsSince, i.rejections = now, 0
	}
	i.rejections++
	reason := cause.Error()
	switch {
	case i.rejections == maxRejectionsPerMinute+1:
		instanceID, reason = "", "further rejections in this minute are not recorded"
	case i.rejections > maxRejectionsPerMinute+1:
		return cause
	}
	err := i.change(func(tx *sql.Tx) error {
		return i.record(tx, proto.Event{Kind: kind, InstanceID: instanceID, Reason: reason})
	})
	return errors.Join(cause, err)
}

// ApproveDefinition registers an agent version. A version cannot be redefined.
func (i *Issuer) ApproveDefinition(definition Definition) error {
	if definition.Name == "" || definition.Version == "" || definition.ApprovedBy == "" ||
		len(definition.ExecutableHashes) == 0 || len(definition.ProfileDigests) == 0 {
		return refused("a definition needs a name, version, approver, executable hashes and profile digests")
	}
	body, err := json.Marshal(definition)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err = i.config.DB.Exec(`INSERT INTO wl_definitions (name, version, body, active) VALUES (?, ?, ?, 1)`, definition.Name, definition.Version, string(body))
	return err
}

// WithdrawDefinition revokes an agent version and so every instance of it.
func (i *Issuer) WithdrawDefinition(name, version string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err := i.config.DB.Exec(`UPDATE wl_definitions SET active = 0 WHERE name = ? AND version = ?`, name, version)
	return err
}

// EnrollHost pins a host's launcher key. Replacing a key requires a new host ID.
func (i *Issuer) EnrollHost(hostID string, launcherKey crypto.PublicKey) error {
	encoded, err := proto.MarshalPublicKey(launcherKey)
	if err != nil || hostID == "" {
		return refused("a host needs an id and a supported launcher key")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err = i.config.DB.Exec(`INSERT INTO wl_hosts (id, public_key, active) VALUES (?, ?, 1)`, hostID, encoded)
	return err
}

// DisableHost revokes a host and so every instance on it.
func (i *Issuer) DisableHost(hostID string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err := i.config.DB.Exec(`UPDATE wl_hosts SET active = 0 WHERE id = ?`, hostID)
	return err
}

// Challenge returns a single-use nonce a host's launcher must attest over.
func (i *Issuer) Challenge(hostID string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	var active bool
	if err := i.config.DB.QueryRow(`SELECT active FROM wl_hosts WHERE id = ?`, hostID).Scan(&active); err != nil || !active {
		return "", refused("host %q is not enrolled and active", hostID)
	}
	// An expired challenge can never be used, so it is not kept.
	if _, err := i.config.DB.Exec(`DELETE FROM wl_challenges WHERE expires <= ?`, i.now().UnixNano()); err != nil {
		return "", err
	}
	nonce := proto.NewID("nonce")
	_, err := i.config.DB.Exec(`INSERT INTO wl_challenges (nonce, host_id, expires, used) VALUES (?, ?, ?, 0)`,
		nonce, hostID, i.now().Add(i.config.ChallengeTTL).UnixNano())
	return nonce, err
}

// Register verifies a launch attestation and issues the instance's first
// credential. A verified attestation spends its nonce even if it is refused.
func (i *Issuer) Register(attestation string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	var claimed proto.Attestation
	credential, err := i.register(attestation, &claimed)
	if err != nil {
		return "", i.reject(proto.EventAttestationRejected, claimed.InstanceID, err)
	}
	return credential, nil
}

func (i *Issuer) register(token string, facts *proto.Attestation) (string, error) {
	if err := proto.Unverified(token, facts); err != nil {
		return "", refused("unreadable attestation")
	}
	var hostKey []byte
	if err := i.config.DB.QueryRow(`SELECT public_key FROM wl_hosts WHERE id = ? AND active = 1`, facts.HostID).Scan(&hostKey); err != nil {
		return "", refused("host %q is not enrolled and active", facts.HostID)
	}
	public, err := proto.ParsePublicKey(hostKey)
	if err != nil {
		return "", err
	}
	if err := proto.Open(public, proto.KindAttestation, token, facts); err != nil {
		return "", refused("attestation signature does not match the host launcher key")
	}
	now := i.now()
	spent, err := i.config.DB.Exec(`UPDATE wl_challenges SET used = 1 WHERE nonce = ? AND host_id = ? AND used = 0 AND expires > ?`,
		facts.Nonce, facts.HostID, now.UnixNano())
	if err != nil {
		return "", err
	}
	if rows, err := spent.RowsAffected(); err != nil || rows != 1 {
		return "", refused("nonce is unknown, used, expired or for another host")
	}
	if age := now.Sub(facts.ObservedAt); age > i.config.ChallengeTTL || age < -i.config.ChallengeTTL {
		return "", refused("observation time is outside the allowed window")
	}
	definition, err := i.definition(facts.Definition, facts.Version)
	if err != nil {
		return "", err
	}
	if !slices.Contains(definition.ExecutableHashes, facts.ExecutableHash) {
		return "", refused("executable hash is not approved")
	}
	if !slices.Contains(definition.ProfileDigests, facts.ProfileDigest) {
		return "", refused("containment profile is not approved")
	}
	if _, err := proto.ParsePublicKey(facts.PublicKey); err != nil || facts.InstanceID == "" {
		return "", refused("attestation needs an instance id and a supported proof key")
	}
	credential := proto.Credential{
		Issuer: i.config.ID, InstanceID: facts.InstanceID, HostID: facts.HostID,
		Definition: facts.Definition, Version: facts.Version, ProfileDigest: facts.ProfileDigest,
		PublicKey: facts.PublicKey, IssuedAt: now, NotAfter: now.Add(i.config.CredentialTTL),
	}
	signed, err := proto.Sign(i.config.Key, proto.KindCredential, credential)
	if err != nil {
		return "", err
	}
	err = i.change(func(tx *sql.Tx) error {
		// The primary key and unique thumbprint refuse reused instance IDs and keys.
		if _, err := tx.Exec(`INSERT INTO wl_instances (id, host_id, definition, version, thumbprint, active) VALUES (?, ?, ?, ?, ?, 1)`,
			facts.InstanceID, facts.HostID, facts.Definition, facts.Version, proto.Digest(facts.PublicKey)); err != nil {
			return refused("instance id or proof key has been used before")
		}
		return i.record(tx, proto.Event{Kind: proto.EventAttested, InstanceID: facts.InstanceID})
	})
	if err != nil {
		return "", err
	}
	return signed, nil
}

func (i *Issuer) definition(name, version string) (Definition, error) {
	var body string
	var definition Definition
	if err := i.config.DB.QueryRow(`SELECT body FROM wl_definitions WHERE name = ? AND version = ? AND active = 1`, name, version).Scan(&body); err != nil {
		return definition, refused("agent %s@%s is not approved", name, version)
	}
	return definition, json.Unmarshal([]byte(body), &definition)
}

const liveInstance = `SELECT COUNT(*) FROM wl_instances i
JOIN wl_hosts h ON h.id = i.host_id AND h.active = 1
JOIN wl_definitions d ON d.name = i.definition AND d.version = i.version AND d.active = 1
WHERE i.id = ? AND i.active = 1`

func (i *Issuer) live(instanceID string) error {
	var count int
	if err := i.config.DB.QueryRow(liveInstance, instanceID).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return refused("instance %q is unknown, ended or revoked", instanceID)
	}
	return nil
}

// caller authenticates a call: a current credential of a live instance plus a
// fresh, single-use proof from its key over this purpose and body.
func (i *Issuer) caller(credential, proof, purpose string, body []byte) (proto.Credential, error) {
	var identity proto.Credential
	if err := proto.Open(i.PublicKey(), proto.KindCredential, credential, &identity); err != nil || identity.Issuer != i.config.ID {
		return identity, refused("credential is not from this issuer")
	}
	now := i.now()
	if !now.Before(identity.NotAfter) {
		return identity, refused("credential has expired")
	}
	if err := i.live(identity.InstanceID); err != nil {
		return identity, err
	}
	public, err := proto.ParsePublicKey(identity.PublicKey)
	if err != nil {
		return identity, err
	}
	var held proto.CallProof
	if err := proto.Open(public, proto.KindCallProof, proof, &held); err != nil {
		return identity, refused("proof of possession failed")
	}
	if held.InstanceID != identity.InstanceID || held.Purpose != purpose || held.BodyDigest != proto.Digest(body) || held.Nonce == "" {
		return identity, refused("proof does not cover this call")
	}
	if age := now.Sub(held.IssuedAt); age > i.config.ChallengeTTL || age < -i.config.ChallengeTTL {
		return identity, refused("proof is stale")
	}
	if _, err := i.config.DB.Exec(`INSERT INTO wl_nonces (instance_id, nonce) VALUES (?, ?)`, identity.InstanceID, held.Nonce); err != nil {
		return identity, refused("proof has already been used")
	}
	return identity, nil
}

// Renew replaces a live instance's credential. It never changes ownership.
func (i *Issuer) Renew(credential, proof string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	identity, err := i.caller(credential, proof, proto.PurposeRenew, nil)
	if err != nil {
		return "", i.reject(proto.EventCallRejected, identity.InstanceID, err)
	}
	identity.IssuedAt = i.now()
	identity.NotAfter = identity.IssuedAt.Add(i.config.CredentialTTL)
	signed, err := proto.Sign(i.config.Key, proto.KindCredential, identity)
	if err != nil {
		return "", err
	}
	return signed, i.change(func(tx *sql.Tx) error {
		return i.record(tx, proto.Event{Kind: proto.EventRenewed, InstanceID: identity.InstanceID})
	})
}

// EndInstance terminates or revokes an instance. It cannot be undone.
func (i *Issuer) EndInstance(instanceID, reason string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.change(func(tx *sql.Tx) error {
		ended, err := tx.Exec(`UPDATE wl_instances SET active = 0 WHERE id = ? AND active = 1`, instanceID)
		if err != nil {
			return err
		}
		if rows, err := ended.RowsAffected(); err != nil || rows != 1 {
			return refused("instance %q is not active", instanceID)
		}
		return i.record(tx, proto.Event{Kind: proto.EventInstanceEnded, InstanceID: instanceID, Reason: reason})
	})
}

// Delegate records authority a verified delegator gave one live instance,
// replacing any earlier delegation to it.
func (i *Issuer) Delegate(delegation authority.Delegation) error {
	body, err := json.Marshal(delegation)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if delegation.Delegator == "" {
		return refused("a delegation needs a delegator")
	}
	if err := i.live(delegation.InstanceID); err != nil {
		return err
	}
	return i.change(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO wl_delegations (instance_id, body) VALUES (?, ?) ON CONFLICT(instance_id) DO UPDATE SET body = excluded.body`, delegation.InstanceID, string(body)); err != nil {
			return err
		}
		return i.record(tx, proto.Event{Kind: proto.EventDelegated, InstanceID: delegation.InstanceID, Actor: delegation.Delegator})
	})
}

// SetResourcePolicy sets what a resource server allows.
func (i *Issuer) SetResourcePolicy(audience string, rules []authority.Rule) error {
	if audience == "" {
		return refused("a resource policy needs an audience")
	}
	body, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	_, err = i.config.DB.Exec(`INSERT INTO wl_policies (audience, body) VALUES (?, ?) ON CONFLICT(audience) DO UPDATE SET body = excluded.body`, audience, string(body))
	return err
}

// policy assembles the current layers. Its version digests all of them and the
// audience, so any change invalidates earlier approvals.
func (i *Issuer) policy(identity proto.Credential, audience string) (authority.Policy, error) {
	var policy authority.Policy
	definition, err := i.definition(identity.Definition, identity.Version)
	if err != nil {
		return policy, err
	}
	policy.AgentCeiling = definition.Ceiling
	for _, layer := range []struct {
		query, key string
		out        any
	}{
		{`SELECT body FROM wl_delegations WHERE instance_id = ?`, identity.InstanceID, &policy.Delegation},
		{`SELECT body FROM wl_policies WHERE audience = ?`, audience, &policy.ResourcePolicy},
	} {
		var body string
		switch err := i.config.DB.QueryRow(layer.query, layer.key).Scan(&body); {
		case errors.Is(err, sql.ErrNoRows): // an absent layer permits nothing
		case err != nil:
			return policy, err
		default:
			if err := json.Unmarshal([]byte(body), layer.out); err != nil {
				return policy, err
			}
		}
	}
	encoded, err := json.Marshal(struct {
		Audience string
		Policy   authority.Policy
	}{audience, policy})
	if err != nil {
		return policy, err
	}
	policy.Version = proto.Digest(encoded)
	return policy, nil
}

// Authorize decides a typed request and mints a grant when allowed. Every
// authenticated request and its decision are recorded.
func (i *Issuer) Authorize(credential, proof string, call AuthorizeCall) (AuthorizeResult, error) {
	var result AuthorizeResult
	body, err := json.Marshal(call)
	if err != nil {
		return result, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	identity, err := i.caller(credential, proof, proto.PurposeAuthorize, body)
	if err == nil && call.Request.InstanceID != identity.InstanceID {
		err = refused("request names another instance")
	}
	if err != nil {
		return result, i.reject(proto.EventCallRejected, identity.InstanceID, err)
	}
	policy, err := i.policy(identity, call.Audience)
	if err != nil {
		return result, err
	}
	now := i.now()
	decision := authority.Evaluate(call.Request, policy, nil, now)
	approvalID := ""
	if decision.Outcome == authority.RequireApproval {
		var approval authority.Approval
		var expires int64
		err := i.config.DB.QueryRow(`SELECT id, instance_id, scope_digest, approved_by, expires FROM wl_approvals
			WHERE instance_id = ? AND scope_digest = ? AND used = 0 AND expires > ? ORDER BY expires LIMIT 1`,
			identity.InstanceID, decision.Scope.Digest(), now.UnixNano()).
			Scan(&approvalID, &approval.InstanceID, &approval.ScopeDigest, &approval.ApprovedBy, &expires)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return result, err
		default:
			approval.ExpiresAt = time.Unix(0, expires)
			decision = authority.Evaluate(call.Request, policy, &approval, now)
		}
	}
	result.DecisionID, result.Decision = proto.NewID("decision"), decision

	var grant proto.Grant
	if decision.Outcome == authority.Allow || decision.Outcome == authority.AllowReduced {
		grant = proto.Grant{
			GrantID: proto.NewID("grant"), CorrelationID: result.DecisionID, Issuer: i.config.ID,
			Audience: call.Audience, PublicKey: identity.PublicKey, Scope: *decision.Scope,
			IssuedAt: now, NotAfter: decision.NotAfter,
		}
		if result.Grant, err = proto.Sign(i.config.Key, proto.KindGrant, grant); err != nil {
			return AuthorizeResult{}, err
		}
	}
	encoded, err := json.Marshal(decision)
	if err != nil {
		return AuthorizeResult{}, err
	}
	err = i.change(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO wl_decisions (id, instance_id, request, decision, policy_version, at) VALUES (?, ?, ?, ?, ?, ?)`,
			result.DecisionID, identity.InstanceID, string(body), string(encoded), policy.Version, now.UnixNano()); err != nil {
			return err
		}
		event := proto.Event{
			Kind: proto.EventDecision, CorrelationID: result.DecisionID, InstanceID: identity.InstanceID,
			PolicyVersion: policy.Version, Actor: call.Request.Delegator,
			Reason: strings.TrimSuffix(string(decision.Outcome)+"/"+string(decision.Reason), "/"),
		}
		if err := i.record(tx, event); err != nil {
			return err
		}
		if result.Grant == "" {
			return nil
		}
		if approvalID != "" {
			if _, err := tx.Exec(`UPDATE wl_approvals SET used = 1 WHERE id = ?`, approvalID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO wl_grants (id, instance_id, correlation_id, revoked) VALUES (?, ?, ?, 0)`,
			grant.GrantID, identity.InstanceID, result.DecisionID); err != nil {
			return err
		}
		event.Kind, event.GrantID, event.Reason = proto.EventGrantIssued, grant.GrantID, ""
		return i.record(tx, event)
	})
	if err != nil {
		return AuthorizeResult{}, err
	}
	return result, nil
}

// Approve records a human approval of the exact scope a decision asked for. It
// can be used for one grant.
func (i *Issuer) Approve(decisionID, approver string, ttl time.Duration) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	var instanceID, body, version string
	if err := i.config.DB.QueryRow(`SELECT instance_id, decision, policy_version FROM wl_decisions WHERE id = ?`, decisionID).
		Scan(&instanceID, &body, &version); err != nil {
		return refused("unknown decision %q", decisionID)
	}
	var decision authority.Decision
	if err := json.Unmarshal([]byte(body), &decision); err != nil {
		return err
	}
	if decision.Outcome != authority.RequireApproval || decision.Scope == nil || approver == "" || ttl <= 0 {
		return refused("only a pending decision can be approved, by a named approver, for a positive time")
	}
	return i.change(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO wl_approvals (id, instance_id, scope_digest, approved_by, expires, used) VALUES (?, ?, ?, ?, ?, 0)`,
			proto.NewID("approval"), instanceID, decision.Scope.Digest(), approver, i.now().Add(ttl).UnixNano()); err != nil {
			return err
		}
		return i.record(tx, proto.Event{Kind: proto.EventApproved, CorrelationID: decisionID, InstanceID: instanceID, PolicyVersion: version, Actor: approver})
	})
}

// RevokeGrant revokes one grant.
func (i *Issuer) RevokeGrant(grantID, reason string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	var instanceID, correlation string
	if err := i.config.DB.QueryRow(`SELECT instance_id, correlation_id FROM wl_grants WHERE id = ?`, grantID).Scan(&instanceID, &correlation); err != nil {
		return refused("unknown grant %q", grantID)
	}
	return i.change(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE wl_grants SET revoked = 1 WHERE id = ?`, grantID); err != nil {
			return err
		}
		return i.record(tx, proto.Event{Kind: proto.EventGrantRevoked, CorrelationID: correlation, InstanceID: instanceID, GrantID: grantID, Reason: reason})
	})
}

// Status returns the signed revocation status verifiers must keep fresh.
func (i *Issuer) Status() (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	status := proto.Status{Issuer: i.config.ID, AsOf: i.now()}
	var err error
	status.RevokedInstances, err = i.column(`SELECT i.id FROM wl_instances i
		LEFT JOIN wl_hosts h ON h.id = i.host_id
		LEFT JOIN wl_definitions d ON d.name = i.definition AND d.version = i.version
		WHERE i.active = 0 OR COALESCE(h.active, 0) = 0 OR COALESCE(d.active, 0) = 0 ORDER BY i.id`)
	if err != nil {
		return "", err
	}
	if status.RevokedGrants, err = i.column(`SELECT id FROM wl_grants WHERE revoked = 1 ORDER BY id`); err != nil {
		return "", err
	}
	return proto.Sign(i.config.Key, proto.KindStatus, status)
}

func (i *Issuer) column(query string, args ...any) ([]string, error) {
	rows, err := i.config.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// Events returns everything the issuer observed, oldest first.
func (i *Issuer) Events() ([]proto.Event, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	bodies, err := i.column(`SELECT body FROM wl_events ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	events := make([]proto.Event, len(bodies))
	for index, body := range bodies {
		if err := json.Unmarshal([]byte(body), &events[index]); err != nil {
			return nil, err
		}
	}
	return events, nil
}
