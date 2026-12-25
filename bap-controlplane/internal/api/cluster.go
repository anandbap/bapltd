package api

// Several nodes over one PostgreSQL database behave as one control plane. Every node keeps the state
// in memory as a single node does. A batch of requests then runs inside one transaction that holds an
// advisory lock: the node first takes over whatever other nodes committed, serves the batch, commits,
// and only then releases the responses. Writes therefore do not scale with nodes; they are correct
// and survive the loss of a node.
//
// Not shared yet: approver sign-ins in progress, stream tickets, the discovery inventory, watch-mode
// observations, and endpoint step-up challenges.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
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
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS authority_grant (grant_id TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, generation INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS authority_grant_generation ON authority_grant (generation);
 CREATE TABLE IF NOT EXISTS authority_proof (key BLOB PRIMARY KEY, expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS authority_proof_expires ON authority_proof (expires);`); err != nil {
		return err
	}
	s.minter.Share(func(key []byte, expires time.Time) (bool, error) {
		result, err := db.Exec(`INSERT INTO authority_proof (key, expires) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`, key, expires.Unix())
		if err != nil {
			// The caller reports this to the client, so the database says nothing in it.
			log.Printf("[bapcontrolplane] record proof: %v", err)
			s.proofFailed.Store(true)
			return false, errors.New("proof could not be recorded; retry")
		}
		n, err := result.RowsAffected()
		return n == 1, err
	})
	s.mux.HandleFunc(authorityStatsPath, s.requireAdminAuth(s.handleAuthorityStats))
	s.shared = true
	s.lockDB = lockDB
	go s.pruneShared(db)
	return nil
}

func (s *Server) pruneShared(db *sql.DB) {
	for range time.Tick(time.Minute) {
		_, _ = db.Exec(`DELETE FROM authority_proof WHERE expires < ?`, time.Now().Unix())
		// Expired grants are refused on their own; the margin matches the minter's.
		_, _ = db.Exec(`DELETE FROM authority_grant WHERE expires > 0 AND expires < ?`, time.Now().Add(-10*time.Minute).Unix())
	}
}

// withAuthority runs fn as the only node changing authority, on the latest state, and commits what
// it changed. mutated says fn may have written tables of its own that other nodes must reload.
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
	s.proofFailed.Store(false)
	if err := recovered(fn); err != nil {
		d.stale = true
		return err
	}
	lap(&s.stats.handlers)
	// A request answered without its proof recorded would be a refusal that is not true: fail the batch.
	if s.proofFailed.Load() {
		d.stale = true
		return errors.New("a proof could not be recorded")
	}
	defer lap(&s.stats.commit)
	if err := s.commitAuthorityIn(tx, mutated); err != nil {
		// Memory now holds changes the database refused. Load it all again before the next batch.
		d.stale = true
		return err
	}
	return nil
}

// syncShared takes over what other nodes committed since this node's generation.
func (s *Server) syncShared(tx *sql.Tx) error {
	d := s.durable
	var generation int64
	if err := tx.QueryRow(`SELECT generation FROM authority_checkpoint WHERE id=1`).Scan(&generation); err != nil {
		return err
	}
	if generation == d.generation && !d.stale {
		return nil
	}
	s.stats.reloads.Add(1)
	s.stats.fullReloads.Add(1)
	var raw []byte
	var digest string
	if err := tx.QueryRow(`SELECT payload, digest FROM authority_checkpoint WHERE id=1`).Scan(&raw, &digest); err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return fmt.Errorf("authority checkpoint integrity mismatch")
	}
	var checkpoint authorityCheckpoint
	if err := json.Unmarshal(raw, &checkpoint); err != nil {
		return err
	}

	rows, err := tx.Query(`SELECT payload FROM authority_audit WHERE sequence > ? ORDER BY sequence`, d.auditCount)
	if err != nil {
		return err
	}
	var events []audit.Event
	for rows.Next() {
		var payload []byte
		var event audit.Event
		if err := rows.Scan(&payload); err != nil {
			rows.Close()
			return err
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			rows.Close()
			return err
		}
		events = append(events, event)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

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

	since := d.generation
	if d.stale {
		s.minter.ForgetGrants()
		since = 0
	}
	if err := s.loadGrants(tx, since); err != nil {
		return err
	}
	if err := s.auditStore.Rebase(d.auditCount, events, d.stale); err != nil {
		return err
	}
	d.auditCount += len(events)
	d.generation, d.lastDigest, d.stale = generation, digest, false

	db := s.sessionStore.PersistenceDB() // not the lock pool: these stores keep what they are given
	if err := s.instances.Persist(db); err != nil {
		return err
	}
	if err := s.auditSync.Persist(db); err != nil {
		return err
	}
	return nil
}

func (s *Server) loadGrants(tx *sql.Tx, since int64) error {
	rows, err := tx.Query(`SELECT body FROM authority_grant WHERE generation > ?`, since)
	if err != nil {
		return err
	}
	defer rows.Close()
	var records []authz.GrantRecord
	for rows.Next() {
		var body string
		var record authz.GrantRecord
		if err := rows.Scan(&body); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(body), &record); err != nil {
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.minter.ApplyGrants(records)
	return nil
}

func saveGrants(tx *sql.Tx, records []authz.GrantRecord, generation int64) error {
	for _, record := range records {
		body, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO authority_grant (grant_id, body, expires, generation) VALUES (?, ?, ?, ?)
 ON CONFLICT (grant_id) DO UPDATE SET body = excluded.body, expires = excluded.expires, generation = excluded.generation`,
			record.ID, string(body), record.Exp, generation); err != nil {
			log.Printf("[bapcontrolplane] grant state not saved: %v", err)
			return err
		}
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
