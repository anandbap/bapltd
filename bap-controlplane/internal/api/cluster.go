package api

// Several nodes over one PostgreSQL database behave as one control plane. Every node keeps the state
// in memory as a single node does. A batch of requests then runs inside one transaction that holds an
// advisory lock: the node first takes over whatever other nodes committed, serves the batch, commits,
// and only then releases the responses. Writes therefore do not scale with nodes; they are correct
// and survive the loss of a node.
//
// What the batch changes is written through that one transaction, so a batch that fails leaves
// nothing behind for another node to read. (The session store's own tables are the exception: they are
// written as they were before.)
//
// Not shared yet: approver sign-ins in progress, the discovery inventory and watch-mode observations.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/pgdb"
)

const authorityStatsPath = "/api/v1/admin/authority/stats"

// EnableSharedAuthority makes EnableDurability share its state with other nodes. Call it first, and
// hold pgdb.Lock until EnableDurability returns.
//
// lockDB is a pool of its own for the transaction that holds the authority lock. Handlers write
// through the session pool while that transaction is open, and that pool has a single connection.
func (s *Server) EnableSharedAuthority(lockDB *sql.DB) error {
	db := s.sessionStore.PersistenceDB()
	if db == nil || lockDB == nil || lockDB == db {
		return fmt.Errorf("shared authority requires PostgreSQL")
	}
	// The generation columns say which batch last wrote a row, so that a node reads only newer ones.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS authority_grant (grant_id TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, generation INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS authority_grant_generation ON authority_grant (generation);
 ALTER TABLE agent_instances ADD COLUMN IF NOT EXISTS generation INTEGER NOT NULL DEFAULT 0;
 CREATE INDEX IF NOT EXISTS agent_instances_generation ON agent_instances (generation);
 ALTER TABLE audit_sync_state ADD COLUMN IF NOT EXISTS generation INTEGER NOT NULL DEFAULT 0;
 CREATE INDEX IF NOT EXISTS audit_sync_state_generation ON audit_sync_state (generation);
 CREATE SEQUENCE IF NOT EXISTS authority_status_idx MINVALUE 0 START WITH 0;`); err != nil {
		return err
	}
	s.minter.Share(s.recordProof, s.nextStatusIndex)
	s.inventory.Share()
	s.instances.Write = func(id, body string) { s.writeRow("agent_instances", "id", id, body) }
	s.auditSync.Write = func(id, body string) { s.writeRow("audit_sync_state", "instance", id, body) }
	s.mux.HandleFunc(authorityStatsPath, s.requireAdminAuth(s.handleAuthorityStats))
	feed, err := newNodeFeed(db, func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, int64(feedLockKey))
		return err
	})
	if err != nil {
		return err
	}
	s.shareFeeds(feed)
	s.shared = true
	s.lockDB = lockDB
	go s.runFeeds()
	return nil
}

// batchDB is where a change belonging to the running batch goes. Only code that holds the authority
// lock writes (serveUnlocked sees to that), so s.batch needs no lock of its own.
func (s *Server) batchDB() interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
} {
	if s.batch != nil {
		return s.batch
	}
	return s.sessionStore.PersistenceDB()
}

// writeFailure fails the running batch: answering as if the change were recorded would be untrue.
func (s *Server) writeFailure(what string, err error) {
	log.Printf("[bapcontrolplane] record %s: %v", what, err)
	s.writeFailed.Store(true)
}

func (s *Server) recordProof(key []byte, expires time.Time) (bool, error) {
	result, err := s.batchDB().Exec(`INSERT INTO authority_proof (key, expires) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`, key, expires.Unix())
	if err != nil {
		// The caller reports this to the client, so the database says nothing in it.
		s.writeFailure("proof", err)
		return false, errors.New("proof could not be recorded; retry")
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// nextStatusIndex gives a new grant a place in the status list that no other node will give out, and
// that is at least floor, the first place this node knows to be free.
func (s *Server) nextStatusIndex(floor int) int {
	var index int
	if err := s.batchDB().QueryRow(`SELECT setval('authority_status_idx', GREATEST(nextval('authority_status_idx'), ?))`, floor).Scan(&index); err != nil {
		s.writeFailure("status list entry", err)
		return floor
	}
	return index
}

func (s *Server) writeRow(table, keyColumn, key, body string) {
	s.wrote.Store(true)
	// table and keyColumn are the two constant pairs in EnableSharedAuthority.
	if _, err := s.batchDB().Exec(`INSERT INTO `+table+` (`+keyColumn+`, body, generation)
 VALUES (?, ?, COALESCE((SELECT generation+1 FROM authority_checkpoint WHERE id=1), 1))
 ON CONFLICT (`+keyColumn+`) DO UPDATE SET body = excluded.body, generation = excluded.generation`, key, body); err != nil {
		s.writeFailure(table, err)
	}
}

// pruneShared removes rows that have expired.
func (s *Server) pruneShared(db *sql.DB) {
	for range time.Tick(time.Minute) {
		_, _ = db.Exec(`DELETE FROM authority_proof WHERE expires < ?`, time.Now().Unix())
		// Expired grants are refused on their own; the margin matches the minter's.
		if s.shared {
			_, _ = db.Exec(`DELETE FROM authority_grant WHERE expires > 0 AND expires < ?`, time.Now().Add(-10*time.Minute).Unix())
		}
	}
}

// withAuthority runs fn as the only node changing authority, on the latest state, and commits what
// it changed. mutated says fn may have changed something that only a new generation would show.
func (s *Server) withAuthority(mutated bool, requests int, fn func()) error {
	d := s.durable
	d.mu.Lock()
	defer d.mu.Unlock()
	s.stats.batches.Add(1)
	s.stats.requests.Add(int64(requests))
	started := time.Now()
	lap := func(into *atomic.Int64) {
		now := time.Now()
		into.Add(int64(now.Sub(started)))
		started = now
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, pgdb.AuthorityLock); err != nil {
		return err
	}
	lap(&s.stats.lockWait)
	if err := s.syncShared(tx); err != nil {
		d.stale = true
		return fmt.Errorf("sync from the database: %w", err)
	}
	lap(&s.stats.syncTime)
	s.writeFailed.Store(false)
	s.wrote.Store(false)
	s.batch = tx
	defer func() { s.batch = nil }()
	statements, waited := pgdb.Usage()
	if err := recovered(fn); err != nil {
		d.stale = true
		return err
	}
	lap(&s.stats.handlers)
	// Process-wide, so the little that runs outside the lock is counted here too.
	ran, took := pgdb.Usage()
	s.stats.statements.Add(ran - statements)
	s.stats.database.Add(took - waited)
	// A request answered without its change recorded would be an answer that is not true.
	if s.writeFailed.Load() {
		d.stale = true
		return errors.New("a change could not be recorded")
	}
	defer lap(&s.stats.commit)
	if err := s.commitAuthorityIn(tx, mutated || s.wrote.Load()); err != nil {
		// Memory now holds changes the database refused. Load it all again before the next batch.
		d.stale = true
		return err
	}
	return nil
}

// syncShared takes over what other nodes committed since this node's generation. Usually that is a few
// audit events, grants and rows; the whole checkpoint is read only when another node changed it.
func (s *Server) syncShared(tx *sql.Tx) error {
	d := s.durable
	var generation int64
	var digest string
	if err := tx.QueryRow(`SELECT generation, digest FROM authority_checkpoint WHERE id=1`).Scan(&generation, &digest); err != nil {
		return err
	}
	if generation == d.generation && !d.stale {
		return nil
	}
	s.stats.reloads.Add(1)

	// Read everything before changing anything in memory.
	var checkpoint *authorityCheckpoint
	if d.stale || digest != d.lastDigest {
		s.stats.fullReloads.Add(1)
		var raw []byte
		if err := tx.QueryRow(`SELECT payload FROM authority_checkpoint WHERE id=1`).Scan(&raw); err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
			return fmt.Errorf("authority checkpoint integrity mismatch")
		}
		checkpoint = new(authorityCheckpoint)
		if err := json.Unmarshal(raw, checkpoint); err != nil {
			return err
		}
	}
	var events []audit.Event
	err := eachRow(tx, `SELECT payload FROM authority_audit WHERE sequence > ? ORDER BY sequence`, d.auditCount, func(rows *sql.Rows) error {
		var payload []byte
		var event audit.Event
		if err := rows.Scan(&payload); err != nil {
			return err
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return err
		}
		events = append(events, event)
		return nil
	})
	if err != nil {
		return err
	}
	var instanceRows []string
	var syncRows [][2]string
	since := d.generation
	if d.stale {
		since = 0
	} else { // a stale node reads these tables whole, below
		if err := eachRow(tx, `SELECT body FROM agent_instances WHERE generation > ?`, since, func(rows *sql.Rows) error {
			var body string
			err := rows.Scan(&body)
			instanceRows = append(instanceRows, body)
			return err
		}); err != nil {
			return err
		}
		if err := eachRow(tx, `SELECT instance, body FROM audit_sync_state WHERE generation > ?`, since, func(rows *sql.Rows) error {
			var row [2]string
			err := rows.Scan(&row[0], &row[1])
			syncRows = append(syncRows, row)
			return err
		}); err != nil {
			return err
		}
	}
	grants, err := readGrants(tx, since)
	if err != nil {
		return err
	}
	if d.stale {
		// These replace what is held, so doing it again after a later failure is safe.
		db := s.sessionStore.PersistenceDB() // not the lock pool: these stores keep what they are given
		if err := s.instances.Persist(db); err != nil {
			return err
		}
		if err := s.auditSync.Persist(db); err != nil {
			return err
		}
	}

	// From here on nothing reads the database: a read that failed halfway would leave events added
	// twice by the next attempt.
	if checkpoint != nil {
		for name, codec := range s.checkpointStores() {
			if len(checkpoint.Stores[name]) == 0 {
				if addedStores[name] {
					continue
				}
				return fmt.Errorf("authority checkpoint missing %s", name)
			}
			if name == "sessions" {
				err = s.sessionStore.ReplaceFromCheckpoint(checkpoint.Stores[name], events)
			} else {
				err = codec.RestoreCheckpoint(checkpoint.Stores[name])
			}
			if err != nil {
				return fmt.Errorf("restore %s: %w", name, err)
			}
		}
		s.recoveryMu.Lock()
		s.recoveryRestores = checkpoint.Restorations
		s.recoveryMu.Unlock()
	} else {
		s.sessionStore.AddCommittedEvents(events)
	}
	if d.stale {
		s.minter.ForgetGrants()
	}
	for _, body := range instanceRows {
		if err := s.instances.Apply(body); err != nil {
			return err
		}
	}
	s.applyGrants(grants)
	for _, row := range syncRows {
		s.auditSync.Apply(row[0], row[1])
	}
	if err := s.auditStore.Rebase(d.auditCount, events, d.stale); err != nil {
		return err
	}
	d.auditCount += len(events)
	d.generation, d.lastDigest, d.stale = generation, digest, false
	return nil
}

func eachRow(tx *sql.Tx, query string, since any, row func(*sql.Rows) error) error {
	rows, err := tx.Query(query, since)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Server) loadGrants(tx *sql.Tx, since int64) error {
	records, err := readGrants(tx, since)
	if err != nil {
		return err
	}
	s.applyGrants(records)
	return nil
}

// applyGrants takes over grant records, including which agent instance holds each grant.
func (s *Server) applyGrants(records []authz.GrantRecord) {
	s.minter.ApplyGrants(records)
	for _, g := range records {
		if g.Instance != "" {
			s.instances.RecordGrant(g.Instance, g.ID, time.Unix(g.Exp, 0))
		}
	}
}

func readGrants(tx *sql.Tx, since int64) ([]authz.GrantRecord, error) {
	var records []authz.GrantRecord
	err := eachRow(tx, `SELECT body FROM authority_grant WHERE generation > ?`, since, func(rows *sql.Rows) error {
		var body string
		var record authz.GrantRecord
		if err := rows.Scan(&body); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(body), &record); err != nil {
			return err
		}
		records = append(records, record)
		return nil
	})
	return records, err
}

func saveGrants(tx *sql.Tx, records []authz.GrantRecord, generation int64) error {
	rows := make([]any, 0, 4*len(records))
	for _, record := range records {
		body, err := json.Marshal(record)
		if err != nil {
			return err
		}
		rows = append(rows, record.ID, string(body), record.Exp, generation)
	}
	err := insertRows(tx, `INSERT INTO authority_grant (grant_id, body, expires, generation) VALUES `,
		` ON CONFLICT (grant_id) DO UPDATE SET body = excluded.body, expires = excluded.expires, generation = excluded.generation`, 4, rows)
	if err != nil {
		log.Printf("[bapcontrolplane] grant state not saved: %v", err)
	}
	return err
}

// rowsPerInsert keeps a statement well inside both databases' parameter limits.
const rowsPerInsert = 100

// insertRows writes args, taken columns at a time, in as few statements as it can: one round trip a
// row is what made committing a large batch slow.
func insertRows(tx *sql.Tx, head, tail string, columns int, args []any) error {
	row := "(" + strings.Repeat("?,", columns-1) + "?)"
	for len(args) > 0 {
		n := min(len(args)/columns, rowsPerInsert)
		if _, err := tx.Exec(head+strings.Repeat(row+",", n-1)+row+tail, args[:n*columns]...); err != nil {
			return err
		}
		args = args[n*columns:]
	}
	return nil
}

// recovered runs fn and returns a panic as an error, so that the batch is rolled back.
func recovered(fn func()) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[bapcontrolplane] panic: %v\n%s", p, debug.Stack())
			err = fmt.Errorf("handler panic: %v", p)
		}
	}()
	fn()
	return nil
}
