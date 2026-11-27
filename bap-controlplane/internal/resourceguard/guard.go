// Package resourceguard enforces managed grants at the protected resource
// (BAP-1505). The resource owns the consumption decision: the use count, the
// idempotency record, the business mutation, the receipt and the outbox event
// commit in one transaction of the resource's own database.
package resourceguard

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	proto "bap-controlplane/pkg/workloadproto"
)

// Reasons a write is denied.
const (
	ReasonInvalidGrant        = "invalid_grant"
	ReasonWrongAudience       = "wrong_audience"
	ReasonInvalidProof        = "invalid_proof"
	ReasonProofMismatch       = "proof_mismatch"
	ReasonStaleProof          = "stale_proof"
	ReasonOutsideScope        = "outside_scope"
	ReasonIdempotencyConflict = "idempotency_conflict"
	ReasonExpired             = "grant_expired"
	ReasonStatusUnavailable   = "status_unavailable"
	ReasonStatusStale         = "status_stale"
	ReasonRevoked             = "revoked"
	ReasonUsesExhausted       = "uses_exhausted"
)

// Denial is a refusal that caused no effect.
type Denial struct{ Reason string }

func (d *Denial) Error() string { return "write denied: " + d.Reason }

// Write is one protected request.
type Write struct {
	Grant          string
	Proof          string
	Operation      string
	Resource       string
	IdempotencyKey string
	Body           []byte
}

// Outcome is a committed effect. Replayed means it was committed earlier and
// this call caused nothing.
type Outcome struct {
	Receipt  string
	Replayed bool
}

// Mutation performs the business change inside the guard's transaction. It must
// not have effects outside tx.
type Mutation func(ctx context.Context, tx *sql.Tx, write Write) (result string, err error)

// Config configures a Guard. The database must be limited to one open
// connection.
type Config struct {
	Audience  string
	Issuer    string
	IssuerKey ed25519.PublicKey
	Key       crypto.Signer // signs receipts
	DB        *sql.DB
	// Status fetches the issuer's signed revocation status.
	Status       func(context.Context) (string, error)
	Apply        Mutation
	Now          func() time.Time
	MaxStatusAge time.Duration // default 30s
	ProofWindow  time.Duration // default 60s
}

// Guard is the only supported path to the protected mutation.
type Guard struct{ config Config }

const schema = `
CREATE TABLE IF NOT EXISTS rg_effects (
	instance_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, grant_id TEXT NOT NULL,
	request_digest TEXT NOT NULL, receipt TEXT NOT NULL,
	PRIMARY KEY (instance_id, idempotency_key));
CREATE INDEX IF NOT EXISTS rg_effects_grant ON rg_effects (grant_id);
CREATE TABLE IF NOT EXISTS rg_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
`

// New opens a guard over the resource database.
func New(config Config) (*Guard, error) {
	if config.Audience == "" || config.Issuer == "" || len(config.IssuerKey) != ed25519.PublicKeySize ||
		config.Key == nil || config.DB == nil || config.Status == nil || config.Apply == nil {
		return nil, errors.New("resource guard is missing required configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.MaxStatusAge <= 0 {
		config.MaxStatusAge = 30 * time.Second
	}
	if config.ProofWindow <= 0 {
		config.ProofWindow = time.Minute
	}
	if _, err := config.DB.Exec(schema); err != nil {
		return nil, err
	}
	return &Guard{config: config}, nil
}

// Observer is the identity the guard's events carry.
func (g *Guard) Observer() string { return "resource:" + g.config.Audience }

func (g *Guard) now() time.Time { return g.config.Now().UTC() }

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (g *Guard) record(ctx context.Context, db execer, grant proto.Grant, kind, reason, receipt string) error {
	body, err := json.Marshal(proto.Event{
		ID: proto.NewID("evt"), Observer: g.Observer(), Kind: kind, CorrelationID: grant.CorrelationID,
		InstanceID: grant.Scope.InstanceID, GrantID: grant.GrantID, PolicyVersion: grant.Scope.PolicyVersion,
		Reason: reason, Receipt: receipt, At: g.now(),
	})
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO rg_outbox (body) VALUES (?)`, string(body))
	return err
}

// deny records a refusal. grant is zero when it could not be verified, so that
// unverified claims are never attributed to anyone.
func (g *Guard) deny(ctx context.Context, grant proto.Grant, reason string) (Outcome, error) {
	denial := &Denial{Reason: reason}
	return Outcome{}, errors.Join(denial, g.record(ctx, g.config.DB, grant, proto.EventDenied, reason, ""))
}

func recorded(ctx context.Context, db querier, instanceID, key, digest string) (Outcome, bool, error) {
	var stored, receipt string
	err := db.QueryRowContext(ctx, `SELECT request_digest, receipt FROM rg_effects WHERE instance_id = ? AND idempotency_key = ?`, instanceID, key).
		Scan(&stored, &receipt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Outcome{}, false, nil
	case err != nil:
		return Outcome{}, false, err
	case stored != digest:
		return Outcome{}, true, &Denial{Reason: ReasonIdempotencyConflict}
	}
	return Outcome{Receipt: receipt, Replayed: true}, true, nil
}

// status checks that a fresh, signed status does not revoke the grant.
func (g *Guard) status(ctx context.Context, grant proto.Grant) string {
	token, err := g.config.Status(ctx)
	if err != nil {
		return ReasonStatusUnavailable
	}
	var status proto.Status
	if err := proto.Open(g.config.IssuerKey, proto.KindStatus, token, &status); err != nil || status.Issuer != g.config.Issuer {
		return ReasonStatusUnavailable
	}
	if age := g.now().Sub(status.AsOf); age > g.config.MaxStatusAge || age < -g.config.MaxStatusAge {
		return ReasonStatusStale
	}
	if slices.Contains(status.RevokedInstances, grant.Scope.InstanceID) || slices.Contains(status.RevokedGrants, grant.GrantID) {
		return ReasonRevoked
	}
	return ""
}

// Execute verifies and commits one write. A *Denial means nothing happened. Any
// other error may leave the outcome unknown; retry with the same idempotency
// key to learn it.
//
// Retrying an identical committed request, with a valid proof, returns the
// recorded receipt even after the grant has expired or been revoked, because it
// causes no new effect.
func (g *Guard) Execute(ctx context.Context, write Write) (Outcome, error) {
	var grant proto.Grant
	if err := proto.Open(g.config.IssuerKey, proto.KindGrant, write.Grant, &grant); err != nil {
		return g.deny(ctx, proto.Grant{}, ReasonInvalidGrant)
	}
	if grant.Issuer != g.config.Issuer || grant.Audience != g.config.Audience {
		return g.deny(ctx, grant, ReasonWrongAudience)
	}
	public, err := proto.ParsePublicKey(grant.PublicKey)
	if err != nil {
		return g.deny(ctx, grant, ReasonInvalidGrant)
	}
	var proof proto.WriteProof
	if err := proto.Open(public, proto.KindWriteProof, write.Proof, &proof); err != nil {
		return g.deny(ctx, grant, ReasonInvalidProof)
	}
	bodyDigest := proto.Digest(write.Body)
	if proof.GrantDigest != proto.Digest([]byte(write.Grant)) || proof.Audience != g.config.Audience ||
		proof.Operation != write.Operation || proof.Resource != write.Resource ||
		proof.IdempotencyKey != write.IdempotencyKey || write.IdempotencyKey == "" || proof.BodyDigest != bodyDigest {
		return g.deny(ctx, grant, ReasonProofMismatch)
	}
	if age := g.now().Sub(proof.IssuedAt); age > g.config.ProofWindow || age < -g.config.ProofWindow {
		return g.deny(ctx, grant, ReasonStaleProof)
	}
	scope := grant.Scope
	if !scope.Permits(scope.InstanceID, write.Operation, write.Resource) {
		return g.deny(ctx, grant, ReasonOutsideScope)
	}
	encoded, err := json.Marshal([]string{write.Operation, write.Resource, bodyDigest})
	if err != nil {
		return Outcome{}, err
	}
	digest := proto.Digest(encoded)
	if outcome, found, err := recorded(ctx, g.config.DB, scope.InstanceID, write.IdempotencyKey, digest); found || err != nil {
		var denial *Denial
		if errors.As(err, &denial) {
			return g.deny(ctx, grant, denial.Reason)
		}
		return outcome, err
	}
	if !g.now().Before(grant.NotAfter) {
		return g.deny(ctx, grant, ReasonExpired)
	}
	if reason := g.status(ctx, grant); reason != "" {
		return g.deny(ctx, grant, reason)
	}
	// Admission is recorded separately so that a lost result shows as unknown.
	if err := g.record(ctx, g.config.DB, grant, proto.EventAdmitted, "", ""); err != nil {
		return Outcome{}, err
	}
	return g.commit(ctx, grant, write, digest)
}

func (g *Guard) commit(ctx context.Context, grant proto.Grant, write Write, digest string) (Outcome, error) {
	tx, err := g.config.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outcome{}, err
	}
	defer tx.Rollback()
	// The database has one connection, so only one commit is in progress and the
	// checks below see every earlier effect. The transaction must be released
	// before deny can record.
	refuse := func(reason string) (Outcome, error) {
		if err := tx.Rollback(); err != nil {
			return Outcome{}, err
		}
		return g.deny(ctx, grant, reason)
	}
	instanceID := grant.Scope.InstanceID
	if outcome, found, err := recorded(ctx, tx, instanceID, write.IdempotencyKey, digest); found || err != nil {
		var denial *Denial
		if errors.As(err, &denial) {
			return refuse(denial.Reason)
		}
		return outcome, err
	}
	if !g.now().Before(grant.NotAfter) {
		return refuse(ReasonExpired)
	}
	var uses int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM rg_effects WHERE grant_id = ?`, grant.GrantID).Scan(&uses); err != nil {
		return Outcome{}, err
	}
	if uses >= grant.Scope.MaxUses {
		return refuse(ReasonUsesExhausted)
	}
	result, err := g.config.Apply(ctx, tx, write)
	if err != nil {
		if rollback := tx.Rollback(); rollback != nil {
			return Outcome{}, errors.Join(err, rollback)
		}
		return Outcome{}, errors.Join(fmt.Errorf("mutation failed and was rolled back: %w", err),
			g.record(ctx, g.config.DB, grant, proto.EventFailed, "mutation_failed", ""))
	}
	receipt, err := proto.Sign(g.config.Key, proto.KindReceipt, proto.Receipt{
		ReceiptID: proto.NewID("receipt"), Audience: g.config.Audience, GrantID: grant.GrantID,
		CorrelationID: grant.CorrelationID, InstanceID: instanceID, Operation: write.Operation,
		Resource: write.Resource, IdempotencyKey: write.IdempotencyKey, RequestDigest: digest,
		Result: result, PolicyVersion: grant.Scope.PolicyVersion, CommittedAt: g.now(),
	})
	if err != nil {
		return Outcome{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rg_effects (instance_id, idempotency_key, grant_id, request_digest, receipt) VALUES (?, ?, ?, ?, ?)`,
		instanceID, write.IdempotencyKey, grant.GrantID, digest, receipt); err != nil {
		return Outcome{}, err
	}
	if err := g.record(ctx, tx, grant, proto.EventCommitted, "", receipt); err != nil {
		return Outcome{}, err
	}
	if err := tx.Commit(); err != nil {
		return Outcome{}, err
	}
	return Outcome{Receipt: receipt}, nil
}

// Events returns the outbox, oldest first. Delivery is at least once: readers
// deduplicate by event ID.
func (g *Guard) Events(ctx context.Context) ([]proto.Event, error) {
	rows, err := g.config.DB.QueryContext(ctx, `SELECT body FROM rg_outbox ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []proto.Event
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var event proto.Event
		if err := json.Unmarshal([]byte(body), &event); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
