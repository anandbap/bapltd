package api

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/policy"
)

const maxDurableBatch = 128

// maxDurableBody is above the largest limit any route sets for itself.
const maxDurableBody = 17 << 20

type durableRequest struct {
	r        *http.Request
	recorded *httptest.ResponseRecorder
	done     chan error
}

// A single-node compatibility backend using the existing SQLite pool. The checkpoint and new
// canonical ledger links commit in one transaction before an API response is released. Concurrent
// requests are coalesced into a group commit so one synchronous SQLite transaction confirms the
// whole batch without weakening crash durability. This is deliberately NOT a multi-replica
// PostgreSQL implementation. A generation comparison fences a mistakenly started second writer
// rather than acknowledging divergent authority.
type durableState struct {
	mu         sync.Mutex
	db         *sql.DB
	generation int64
	auditCount int
	lastDigest string
	failure    error
	// stale says memory may differ from the database and must all be read again (shared mode only).
	stale bool

	queueMu    sync.Mutex
	pending    []*durableRequest
	committing bool
}

type checkpointCodec interface {
	MarshalCheckpoint() ([]byte, error)
	RestoreCheckpoint([]byte) error
}

type authorityCheckpoint struct {
	Schema        int                        `json:"schema"`
	TokenIdentity string                     `json:"token_identity"`
	PolicyKey     string                     `json:"policy_key"`
	PolicyPublic  string                     `json:"policy_public"`
	Stores        map[string]json.RawMessage `json:"stores"`
	Restorations  map[string]bool            `json:"restorations"`
	// ServerEpoch is the same on every node that shares the database.
	ServerEpoch string `json:"server_epoch,omitempty"`
}

func (s *Server) checkpointStores() map[string]checkpointCodec {
	return map[string]checkpointCodec{"registry": s.registry, "policy": s.policyStore, "sessions": s.sessionStore,
		"tokens": s.minter, "otc": s.otcStore, "governance": s.govStore, "escalations": s.escalationMgr,
		"write_approvals": s.writeApprovals, "intents": s.intentMgr, "device_sign_ins": deviceSignIns{s},
		"saas_bindings": s.saasTokenMgr, "step_ups": s.endpointMgr, "work_categories": customWorkCategories{s}, "access": s.access, "passkeys": s.passkeys,
		"tenancy": s.tenancy, "setup": s.setup}
}

// Stores added after checkpoints were first written. An older checkpoint lacks them, and they start
// empty. Every other store must be present.
var addedStores = map[string]bool{"write_approvals": true, "intents": true, "device_sign_ins": true, "saas_bindings": true, "step_ups": true, "work_categories": true, "access": true, "passkeys": true, "tenancy": true, "setup": true}

// EnableDurability must run before serving. Existing standalone session tables are retained for
// compatibility; once enabled, the complete checkpoint is authoritative on restart.
// StartStrict makes a new authority start with grant rules enforced and agent approval on. Call it
// before EnableDurability, which leaves an existing authority's settings as they are.
func (s *Server) StartStrict() { s.startStrict = true }

func (s *Server) EnableDurability(allowInitialize bool) error {
	db := s.sessionStore.PersistenceDB()
	if db == nil {
		return fmt.Errorf("durable authority requires a persistent database")
	}
	// authority_proof holds used request proofs (several nodes) and used single-use tokens.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS authority_checkpoint (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS authority_audit (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL, session_id TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS authority_proof (key BLOB PRIMARY KEY, expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS authority_proof_expires ON authority_proof (expires);`); err != nil {
		return err
	}
	// Migrate pre-existing authority_audit tables that predate the indexed session_id column.
	_, _ = db.Exec(`ALTER TABLE authority_audit ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`)
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_authority_audit_session_id ON authority_audit(session_id, sequence)`)
	s.saasTokenMgr.RecordUse = s.recordProof
	go s.pruneShared(db)
	d := &durableState{db: db}
	if s.shared {
		d.db = s.lockDB // the authority transaction must not take the handlers' connection
	}
	var raw []byte
	var digest string
	err := db.QueryRow(`SELECT generation, payload, digest FROM authority_checkpoint WHERE id=1`).Scan(&d.generation, &raw, &digest)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	fresh := err == sql.ErrNoRows
	if err == sql.ErrNoRows && !allowInitialize {
		return fmt.Errorf("authority checkpoint missing; restore the approved database or explicitly initialize a new isolated authority")
	}
	if err == nil {
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
			return fmt.Errorf("authority checkpoint integrity mismatch")
		}
		var checkpoint authorityCheckpoint
		if err := json.Unmarshal(raw, &checkpoint); err != nil {
			return err
		}
		if checkpoint.Schema != 1 || checkpoint.TokenIdentity != s.minter.CheckpointIdentity() {
			return fmt.Errorf("authority checkpoint schema or token-signing identity changed; restore deployment configuration")
		}
		key := ""
		if signer := s.policyStore.Signer(); signer != nil {
			key = signer.KeyID()
		}
		if checkpoint.PolicyKey != key {
			signer := s.policyStore.Signer()
			if signer == nil {
				return fmt.Errorf("authority checkpoint policy signer is missing")
			}
			pub, valid := policy.VerifyRotationChain(checkpoint.PolicyKey, checkpoint.PolicyPublic, signer.Chain(), key)
			if !valid || pub != signer.PublicKeyB64() {
				return fmt.Errorf("authority checkpoint policy-signing identity changed without an authenticated rotation chain")
			}
		}
		for name, codec := range s.checkpointStores() {
			if len(checkpoint.Stores[name]) == 0 {
				if addedStores[name] {
					continue
				}
				return fmt.Errorf("authority checkpoint missing %s", name)
			}
			if err := codec.RestoreCheckpoint(checkpoint.Stores[name]); err != nil {
				return fmt.Errorf("restore %s: %w", name, err)
			}
		}
		s.recoveryRestores = checkpoint.Restorations
		if s.shared && checkpoint.ServerEpoch != "" {
			s.serverEpoch = checkpoint.ServerEpoch
		}
		if s.shared {
			// A node may have written rows since these were loaded, and only later generations are read
			// from here on, so load them again now that this generation is known. Before the grants, which
			// are added to the instances in them, and before the transaction: the pool has one connection.
			if err := s.instances.Persist(db); err != nil {
				return err
			}
			if err := s.auditSync.Persist(db); err != nil {
				return err
			}
			tx, err := db.Begin()
			if err != nil {
				return err
			}
			err = s.loadGrants(tx, 0)
			_ = tx.Rollback()
			if err != nil {
				return err
			}
		}
	}
	rows, err := db.Query(`SELECT sequence, payload FROM authority_audit ORDER BY sequence`)
	if err != nil {
		return err
	}
	var events []audit.Event
	for rows.Next() {
		var sequence int
		var raw []byte
		if err := rows.Scan(&sequence, &raw); err != nil {
			rows.Close()
			return err
		}
		var event audit.Event
		if err := json.Unmarshal(raw, &event); err != nil {
			rows.Close()
			return err
		}
		if sequence != len(events)+1 {
			rows.Close()
			return fmt.Errorf("audit sequence gap")
		}
		events = append(events, event)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if d.generation == 0 && len(events) != 0 {
		return fmt.Errorf("audit history exists without its authority checkpoint")
	}
	s.auditStore.AttachDB(db)
	if err := s.auditStore.RestoreCheckpoint(events); err != nil {
		return err
	}
	if err := s.checkAuditHead(events); err != nil {
		if s.IsProductionMode() {
			return err
		}
		log.Printf("[SECURITY] WARNING (development, not refused): %v", err)
	}
	if len(events) > 0 {
		s.noteCommittedHead(len(events), events[len(events)-1].EventHash)
	}
	s.sessionStore.RestoreEventDetails(events)
	d.auditCount = len(events)
	s.auditStore.TrimCommitted(d.auditCount)
	// Before the first checkpoint, which is what a restart restores.
	if err := s.prepareGrantRules(fresh, time.Now()); err != nil {
		return err
	}
	s.durable = d
	s.policyStore.UseCheckpointPersistence()
	return s.commitAuthority()
}

func (s *Server) prepareGrantRules(fresh bool, now time.Time) error {
	if fresh && (s.startStrict || s.IsProductionMode()) {
		if _, err := s.policyStore.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
			return err
		}
		log.Print("New installation: grant rules are enforced. Add rules and approve agents on the /agents page")
	}
	// The way in for an installation that predates enforced rules: production will not start with
	// them off, so its console cannot be used to turn them on.
	if on, _ := strconv.ParseBool(os.Getenv("BAP_ENFORCE_GRANT_RULES")); on {
		rules := s.policyStore.GrantRules()
		if !rules.Enforce {
			rules.Enforce = true
			if _, err := s.policyStore.SetGrantRules(rules); err != nil {
				return err
			}
			log.Print("Grant rules are now enforced (BAP_ENFORCE_GRANT_RULES): only operations a rule allows are granted")
		}
	}
	if !s.policyStore.GrantDecider().Enforced() && !s.rulesOffAllowed(now) {
		return fmt.Errorf("production requires enforced grant rules: set BAP_ENFORCE_GRANT_RULES=true, or supply a signed, dated exception (bapcontrolplane rules-exception)")
	}
	return nil
}

func (s *Server) commitAuthority() error { return s.commitAuthorityIn(nil, false) }

// commitAuthorityIn commits what changed. In shared mode the caller passes the transaction that holds
// the authority lock, and mutated when tables outside the checkpoint may have been written.
func (s *Server) commitAuthorityIn(tx *sql.Tx, mutated bool) error {
	d := s.durable
	checkpoint := authorityCheckpoint{Schema: 1, TokenIdentity: s.minter.CheckpointIdentity(), Stores: map[string]json.RawMessage{}}
	if s.shared {
		checkpoint.ServerEpoch = s.serverEpoch
	}
	if signer := s.policyStore.Signer(); signer != nil {
		checkpoint.PolicyKey = signer.KeyID()
		checkpoint.PolicyPublic = signer.PublicKeyB64()
	}
	for name, codec := range s.checkpointStores() {
		raw, err := codec.MarshalCheckpoint()
		if err != nil {
			return err
		}
		checkpoint.Stores[name] = raw
	}
	s.recoveryMu.Lock()
	checkpoint.Restorations = make(map[string]bool, len(s.recoveryRestores))
	for k, v := range s.recoveryRestores {
		checkpoint.Restorations[k] = v
	}
	s.recoveryMu.Unlock()
	raw, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	events, count, err := s.auditStore.CheckpointSuffix(d.auditCount)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	// Fast path: when nothing in any checkpointed store changed and no new audit events were
	// recorded, verify writer fencing with a lightweight read instead of rewriting and fsyncing.
	grants := s.minter.ChangedGrants()
	if d.generation > 0 && digest == d.lastDigest && len(events) == 0 && len(grants) == 0 && !mutated {
		if tx != nil {
			return tx.Commit() // proofs are written through it, so it is committed even now
		}
		var dbGen int64
		if err := d.db.QueryRow(`SELECT generation FROM authority_checkpoint WHERE id=1`).Scan(&dbGen); err != nil {
			return err
		}
		if dbGen != d.generation {
			return fmt.Errorf("authority writer generation conflict")
		}
		return nil
	}
	if tx == nil {
		if tx, err = d.db.Begin(); err != nil {
			return err
		}
		defer tx.Rollback()
	}
	var result sql.Result
	if d.generation == 0 {
		result, err = tx.Exec(`INSERT INTO authority_checkpoint(id,generation,payload,digest) VALUES(1,1,?,?)`, raw, digest)
	} else if digest == d.lastDigest {
		// Checkpoint payload is unchanged; bump generation only to keep writer fencing intact
		// while avoiding rewriting the full checkpoint blob on audit-only commits.
		result, err = tx.Exec(`UPDATE authority_checkpoint SET generation=generation+1 WHERE id=1 AND generation=?`, d.generation)
	} else {
		s.stats.checkpointWrites.Add(1)
		s.stats.checkpointBytes.Store(int64(len(raw)))
		result, err = tx.Exec(`UPDATE authority_checkpoint SET generation=generation+1,payload=?,digest=? WHERE id=1 AND generation=?`, raw, digest, d.generation)
	}
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return fmt.Errorf("authority writer generation conflict")
	}
	rows := make([]any, 0, 4*len(events))
	for i, event := range events {
		payload, err := json.Marshal(event)
		if err != nil {
			return err
		}
		rows = append(rows, d.auditCount+i+1, event.EventID, payload, event.SessionID)
	}
	if err := insertRows(tx, `INSERT INTO authority_audit(sequence,event_id,payload,session_id) VALUES `, "", 4, rows); err != nil {
		return err
	}
	if err := saveGrants(tx, grants, d.generation+1); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.minter.ClearChanged()
	d.generation++
	d.auditCount = count
	if len(events) > 0 {
		s.noteCommittedHead(count, events[len(events)-1].EventHash)
	}
	d.lastDigest = digest
	s.auditStore.TrimCommitted(d.auditCount)
	return nil
}

// sharedUnlocked are served without the authority lock: the public keys, which come from the signing
// secret alone and never change while a node runs, and the lock figures, so that reading them does not
// add to them.
var sharedUnlocked = map[string]bool{"/.well-known/jwks.json": true, "/.well-known/spiffe-bundle.json": true, authorityStatsPath: true}

func (s *Server) serveDurably(w http.ResponseWriter, r *http.Request) {
	r = s.withProviderIdentity(r)
	if s.durable == nil {
		s.mux.ServeHTTP(w, r)
		return
	}
	// Shared mode puts every route through the lock: /oauth2/ and /access/ issue and spend grants,
	// which other nodes must see before the answer goes out. /health stays outside so that a busy
	// database does not get a healthy node restarted.
	if s.shared && r.URL.Path == "/health" {
		s.serveUnlocked(w, r)
		return
	}
	// MCP sign-in records used codes and audits tool calls there, and /my audits each session read, so
	// those must be committed too. A federated workload's exchange files its approval request there.
	// Passkeys are enrolled and approvals decided outside /api/.
	writes := r.URL.Path == "/my" || r.URL.Path == "/my/machine" || strings.HasPrefix(r.URL.Path, "/my/passkeys") || strings.HasPrefix(r.URL.Path, "/approve/") || (r.URL.Path == "/oauth2/token" || r.URL.Path == "/oauth2/introspect") && s.mcpSettings() != nil ||
		r.URL.Path == "/oauth2/token" && len(envList("BAP_SPIFFE_GRANT_IDS")) > 0
	if !s.shared && !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/health" && !writes {
		s.mux.ServeHTTP(w, r)
		return
	}
	d := s.durable
	// Streaming reads cannot hold the authority lock for their lifetime. They never issue grants
	// or acknowledge mutations. Every ordinary API read is serialized with writes.
	// Approver sign-in calls the identity provider and changes nothing durable. Holding the lock
	// there would let anyone stall the control plane.
	// sharedUnlocked: see there.
	if strings.HasSuffix(r.URL.Path, "/activity/stream") || strings.HasPrefix(r.URL.Path, approverAuthPath) || r.URL.Path == "/oauth2/authorize" || r.URL.Path == "/oauth2/callback" || r.URL.Path == "/admin/signin" || r.URL.Path == "/admin/callback" || (s.shared && sharedUnlocked[r.URL.Path]) {
		s.serveUnlocked(w, r)
		return
	}
	// Read the body before queueing: a slow sender must not hold everyone behind the lock.
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDurableBody))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "Request body could not be read in full")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	req := &durableRequest{
		r:        r,
		recorded: httptest.NewRecorder(),
		done:     make(chan error, 1),
	}
	d.queueMu.Lock()
	d.pending = append(d.pending, req)
	leader := !d.committing
	if leader {
		d.committing = true
	}
	d.queueMu.Unlock()

	if leader {
		// In its own goroutine: draining goes on for as long as requests arrive, and this request
		// has its own answer to send.
		go s.drainDurableBatches(d)
	}

	if err := <-req.done; err != nil {
		writeError(w, 503, err.Error())
		return
	}
	for key, values := range req.recorded.Header() {
		w.Header()[key] = values
	}
	w.Header().Set("X-BAP-Durability", "committed")
	w.WriteHeader(req.recorded.Code)
	_, _ = w.Write(req.recorded.Body.Bytes())
}

// serveUnlocked serves a request that does not wait for the authority lock. In shared mode it must
// record nothing, and checking a host proof records it, inside whatever batch is running. No route
// served this way accepts a workstation credential, so one that is bound to a key is simply dropped.
func (s *Server) serveUnlocked(w http.ResponseWriter, r *http.Request) {
	if s.shared {
		if claims, err := s.minter.Verify(authorizationToken(r)); err == nil && authz.IsWorkstationCredential(claims) && claims.CnfJKT != "" {
			r.Header.Del("Authorization")
		}
	}
	s.mux.ServeHTTP(w, r)
}

// serveAuthorized serves one request. In shared mode the host proof is checked here, after the node
// has taken over what others committed: checked earlier, a credential this node had not heard of
// yet would pass without proof.
func (s *Server) serveAuthorized(w http.ResponseWriter, r *http.Request) {
	if s.shared && !s.requireHostProof(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

// drainDurableBatches executes queued API requests in bounded batches under d.mu and commits each
// batch with a single synchronous SQLite transaction before releasing any response in that batch.
func (s *Server) drainDurableBatches(d *durableState) {
	for {
		d.queueMu.Lock()
		if len(d.pending) == 0 {
			d.committing = false
			d.queueMu.Unlock()
			return
		}
		n := len(d.pending)
		if n > maxDurableBatch {
			n = maxDurableBatch
		}
		batch := make([]*durableRequest, n)
		copy(batch, d.pending[:n])
		d.pending = d.pending[n:]
		d.queueMu.Unlock()

		var batchErr error
		if s.shared {
			mutated := false
			for _, req := range batch {
				mutated = mutated || (req.r.Method != http.MethodGet && req.r.Method != http.MethodHead)
			}
			if err := s.withAuthority(mutated, len(batch), func() {
				for _, req := range batch {
					_, pattern := s.mux.Handler(req.r)
					start := time.Now()
					s.serveAuthorized(req.recorded, req.r)
					s.stats.addRoute(pattern, time.Since(start))
				}
			}); err != nil {
				log.Printf("[bapcontrolplane] shared authority: %v", err)
				batchErr = fmt.Errorf("Authority change was not durably confirmed; retry")
			}
		} else {
			d.mu.Lock()
			if d.failure != nil {
				batchErr = fmt.Errorf("Durable authority unavailable; operator must restore storage and restart")
			} else {
				for _, req := range batch {
					s.serveRecovered(req)
				}
				// Some GET routes consume login state, so commit all API responses rather than guessing
				// mutation from the HTTP method. Even a rejected request can have security audit evidence.
				if err := s.commitAuthority(); err != nil {
					d.failure = err
					batchErr = fmt.Errorf("Authority change was not durably confirmed; operator must restore storage and restart")
				}
			}
			d.mu.Unlock()
		}

		for _, req := range batch {
			req.done <- batchErr
		}
	}
}

// serveRecovered turns a handler panic into an error for that request. Outside net/http's own
// goroutine a panic would end the process.
func (s *Server) serveRecovered(req *durableRequest) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[bapcontrolplane] panic serving %s: %v\n%s", req.r.URL.Path, p, debug.Stack())
			req.recorded = httptest.NewRecorder()
			writeError(req.recorded, http.StatusInternalServerError, "Internal error")
		}
	}()
	s.mux.ServeHTTP(req.recorded, req.r)
}
