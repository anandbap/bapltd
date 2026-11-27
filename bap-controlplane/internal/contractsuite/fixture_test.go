// Package contractsuite_test is the portable part of the managed path
// qualification (BAP-1507). It runs the issuer, a resource guard and a durable
// fixture backend in one process. It does not exercise an installed product,
// operating-system containment, key custody or network routing.
package contractsuite_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"bap-controlplane/internal/authority"
	"bap-controlplane/internal/evidence"
	"bap-controlplane/internal/resourceguard"
	"bap-controlplane/internal/workload"
	proto "bap-controlplane/pkg/workloadproto"
)

const (
	issuerID = "issuer-test"
	audience = "issues-api"
	hostID   = "host-1"
	issue42  = "repo://example/widgets/issues/42"
	issue43  = "repo://example/widgets/issues/43"
	update   = "issue.update"
	exeHash  = "sha256:approved-executable"
	profile  = "sha256:approved-profile"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *clock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }

type world struct {
	t                                 *testing.T
	dir                               string
	clock                             *clock
	issuerKey, resourceKey, launchKey ed25519.PrivateKey
	issuerDB, resourceDB              *sql.DB
	issuer                            *workload.Issuer
	guard                             *resourceguard.Guard
	// statusOverride replaces the live revocation status when set.
	statusOverride func(context.Context) (string, error)
	failMutation   bool
}

func ed(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	return key
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rules(resource string) []authority.Rule {
	return []authority.Rule{{Operation: update, Resource: resource, MaxTTL: 2 * time.Minute, MaxUses: 1}}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t: t, dir: t.TempDir(), clock: &clock{now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)},
		issuerKey: ed(t), resourceKey: ed(t), launchKey: ed(t),
	}
	w.start()
	t.Cleanup(w.stop)
	must(t, w.issuer.ApproveDefinition(workload.Definition{
		Name: "coder", Version: "1", ExecutableHashes: []string{exeHash}, ProfileDigests: []string{profile},
		ApprovedBy: "user:owner", Ceiling: rules("repo://example/*"),
	}))
	must(t, w.issuer.EnrollHost(hostID, w.launchKey.Public()))
	must(t, w.issuer.SetResourcePolicy(audience, rules("repo://example/widgets/issues/*")))
	return w
}

func (w *world) open(name string) *sql.DB {
	w.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(w.dir, name))
	must(w.t, err)
	db.SetMaxOpenConns(1)
	_, err = db.Exec("PRAGMA synchronous=FULL")
	must(w.t, err)
	return db
}

// start opens both services over whatever their databases already hold.
func (w *world) start() {
	w.t.Helper()
	w.issuerDB, w.resourceDB = w.open("issuer.db"), w.open("resource.db")
	_, err := w.resourceDB.Exec(`CREATE TABLE IF NOT EXISTS issues (resource TEXT PRIMARY KEY, title TEXT NOT NULL, revision INTEGER NOT NULL)`)
	must(w.t, err)
	w.issuer, err = workload.New(workload.Config{ID: issuerID, Key: w.issuerKey, DB: w.issuerDB, Now: w.clock.Now})
	must(w.t, err)
	w.guard, err = resourceguard.New(resourceguard.Config{
		Audience: audience, Issuer: issuerID, IssuerKey: w.issuer.PublicKey(), Key: w.resourceKey,
		DB: w.resourceDB, Now: w.clock.Now,
		Status: func(ctx context.Context) (string, error) {
			if w.statusOverride != nil {
				return w.statusOverride(ctx)
			}
			return w.issuer.Status()
		},
		Apply: func(ctx context.Context, tx *sql.Tx, write resourceguard.Write) (string, error) {
			_, err := tx.ExecContext(ctx, `INSERT INTO issues (resource, title, revision) VALUES (?, ?, 1)
				ON CONFLICT (resource) DO UPDATE SET title = excluded.title, revision = revision + 1`, write.Resource, string(write.Body))
			if err == nil && w.failMutation {
				err = errors.New("backend failure after writing")
			}
			return "updated", err
		},
	})
	must(w.t, err)
}

func (w *world) stop() {
	_ = w.issuerDB.Close()
	_ = w.resourceDB.Close()
}

// mutations counts committed business changes at the protected resource.
func (w *world) mutations() int {
	w.t.Helper()
	var total int
	must(w.t, w.resourceDB.QueryRow(`SELECT COALESCE(SUM(revision), 0) FROM issues`).Scan(&total))
	return total
}

// agent is one launched instance holding its own proof key.
type agent struct {
	w          *world
	id         string
	key        crypto.Signer
	credential string
}

func (w *world) attestation(id string, key crypto.Signer) proto.Attestation {
	w.t.Helper()
	nonce, err := w.issuer.Challenge(hostID)
	must(w.t, err)
	public, err := proto.MarshalPublicKey(key.Public())
	must(w.t, err)
	return proto.Attestation{
		HostID: hostID, InstanceID: id, Definition: "coder", Version: "1", ExecutableHash: exeHash,
		ProfileDigest: profile, PublicKey: public, Nonce: nonce, ObservedAt: w.clock.Now(),
	}
}

func (w *world) sign(key crypto.Signer, kind string, value any) string {
	w.t.Helper()
	token, err := proto.Sign(key, kind, value)
	must(w.t, err)
	return token
}

// launch registers an instance and delegates one issue subtree to it.
func (w *world) launch() *agent {
	w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(w.t, err)
	id := proto.NewID("instance")
	credential, err := w.issuer.Register(w.sign(w.launchKey, proto.KindAttestation, w.attestation(id, key)))
	must(w.t, err)
	must(w.t, w.issuer.Delegate(authority.Delegation{
		Delegator: "user:alex", InstanceID: id, ExpiresAt: w.clock.Now().Add(time.Hour),
		Rules: rules("repo://example/widgets/*"),
	}))
	return &agent{w: w, id: id, key: key, credential: credential}
}

func (a *agent) callProof(key crypto.Signer, purpose string, body []byte) string {
	return a.w.sign(key, proto.KindCallProof, proto.CallProof{
		InstanceID: a.id, Purpose: purpose, BodyDigest: proto.Digest(body),
		Nonce: proto.NewID("call"), IssuedAt: a.w.clock.Now(),
	})
}

func (a *agent) call(resource string) workload.AuthorizeCall {
	return workload.AuthorizeCall{Audience: audience, Request: authority.Request{
		SchemaVersion: authority.SchemaVersion, Delegator: "user:alex", InstanceID: a.id,
		Intent:    &authority.Intent{Operation: update, Resource: resource},
		Requested: authority.Requested{Operations: []string{update}, Resource: resource, TTL: time.Minute, MaxUses: 1},
	}}
}

func (a *agent) authorizeCall(call workload.AuthorizeCall) (workload.AuthorizeResult, error) {
	body, err := json.Marshal(call)
	must(a.w.t, err)
	return a.w.issuer.Authorize(a.credential, a.callProof(a.key, proto.PurposeAuthorize, body), call)
}

func (a *agent) grant(resource string) string {
	a.w.t.Helper()
	result, err := a.authorizeCall(a.call(resource))
	must(a.w.t, err)
	if result.Grant == "" {
		a.w.t.Fatalf("no grant: %s/%s %s", result.Decision.Outcome, result.Decision.Reason, result.Decision.Detail)
	}
	return result.Grant
}

// write builds a request whose proof is signed by key.
func (a *agent) write(key crypto.Signer, grant, resource, idempotency string) resourceguard.Write {
	body := []byte("new title")
	return resourceguard.Write{
		Grant: grant, Operation: update, Resource: resource, IdempotencyKey: idempotency, Body: body,
		Proof: a.w.sign(key, proto.KindWriteProof, proto.WriteProof{
			GrantDigest: proto.Digest([]byte(grant)), Audience: audience, Operation: update, Resource: resource,
			IdempotencyKey: idempotency, BodyDigest: proto.Digest(body), IssuedAt: a.w.clock.Now(),
		}),
	}
}

func (a *agent) execute(grant, resource, idempotency string) (resourceguard.Outcome, error) {
	return a.w.guard.Execute(context.Background(), a.write(a.key, grant, resource, idempotency))
}

func wantDenial(t *testing.T, err error, reason string) {
	t.Helper()
	var denial *resourceguard.Denial
	if !errors.As(err, &denial) || denial.Reason != reason {
		t.Fatalf("err = %v, want denial %s", err, reason)
	}
}

func wantRefusal(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, workload.ErrRefused) {
		t.Fatalf("err = %v, want an issuer refusal", err)
	}
}

func (w *world) streams() []evidence.Stream {
	w.t.Helper()
	issued, err := w.issuer.Events()
	must(w.t, err)
	observed, err := w.guard.Events(context.Background())
	must(w.t, err)
	return []evidence.Stream{
		{Observer: "issuer:" + issuerID, Events: issued},
		{Observer: w.guard.Observer(), Events: observed},
	}
}

func (w *world) reconcile(streams []evidence.Stream) evidence.Report {
	return evidence.Reconcile(streams, map[string]crypto.PublicKey{w.guard.Observer(): w.resourceKey.Public()})
}

func chainFor(t *testing.T, report evidence.Report, correlation string) evidence.Chain {
	t.Helper()
	for _, chain := range report.Chains {
		if chain.CorrelationID == correlation {
			return chain
		}
	}
	t.Fatalf("no chain for %s in %+v", correlation, report)
	return evidence.Chain{}
}
